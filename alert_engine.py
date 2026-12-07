import logging
from ipaddress import ip_address as parse_ip_address

import numpy as np
import pandas as pd

from analyzer import (
    SCOPE_COLUMNS,
    anom_score,
    auth_anomaly_decision,
    clean_logs,
    device_partitions,
    ip_activity,
)
from event_normalizer import SourceTimezones, normalize_events, normalize_source_metadata
from firewall_analysis import analyze_firewall_activity
from store_events import json_safe_evidence, save_or_update_alert
from web_threats import analyze_web_activity


ALERT_COLUMNS=[
    "timestamp", "detected_at", "observed_start", "observed_end", "severity",
    "category", "title", "ip_address", "description", "risk_score", "evidence",
    *SCOPE_COLUMNS,
]
AUTH_EVENT_TYPES={"ssh_login", "vpn_login", "windows_login"}
logger=logging.getLogger(__name__)


def _decision(value):
    #only an explicit True should trigger a rule
    return bool(value) if isinstance(value, (bool, np.bool_)) else None


def _auth_ip(value):
    try:
        return str(parse_ip_address(value))
    except ValueError:
        return None


def _alert(row, category, title, severity, description, risk_score):
    detected_at=pd.Timestamp.now(tz="UTC")
    metadata=normalize_source_metadata(row)
    return {
        "timestamp": detected_at,
        "detected_at": detected_at,
        "observed_start": row.get("observed_start"),
        "observed_end": row.get("observed_end"),
        "severity": severity,
        "category": category,
        "title": title,
        "ip_address": row["ip_address"],
        "description": description,
        "risk_score": risk_score,
        "evidence": json_safe_evidence(row),
        **{field: metadata[field] for field in SCOPE_COLUMNS},
    }


class NoUsableAuthRecords(ValueError):
    """Authentication input was present, but none of it could be analyzed."""


def analyze_auth_activity(
    logs:pd.DataFrame, *, source_timezones:SourceTimezones | None=None,
    trust_timestamp_utc:bool | None=None,
)->pd.DataFrame:
    if logs.empty:
        return pd.DataFrame()

    if trust_timestamp_utc is None:
        trust_timestamp_utc="timestamp_utc" in logs.columns

    #legacy auth imports without a recorder used timezone-naive UTC
    auth_logs=normalize_events(
        logs,
        source_timezones=source_timezones,
        local_recording_fallback=True,
        unlabelled_timezone="UTC",
        trust_timestamp_utc=trust_timestamp_utc,
    )
    if "event_type" not in auth_logs.columns:
        raise ValueError("Missing required field column: event_type")
    auth_logs=auth_logs[auth_logs["event_type"].isin(AUTH_EVENT_TYPES)].copy()
    if auth_logs.empty:
        return pd.DataFrame()

    auth_logs["timestamp"]=auth_logs["timestamp_utc"]
    cleaned=clean_logs(auth_logs)
    cleaned["ip_address"]=cleaned["ip_address"].map(_auth_ip)
    cleaned=cleaned.dropna(subset=["ip_address"]).copy()
    skipped=len(auth_logs)-len(cleaned)
    if cleaned.empty:
        raise NoUsableAuthRecords(
            f"No usable authentication records ({skipped} rejected): "
            "check normalized timestamps, IP addresses, usernames, and statuses."
        )
    if skipped:
        logger.warning("Skipped %d of %d unusable authentication records", skipped, len(auth_logs))

    summaries=[]
    for _, device_logs in device_partitions(cleaned):
        results=anom_score(ip_activity(device_logs))

        #keep the observation range and failed account names for each daily summary
        device_logs["date"]=device_logs["timestamp"].dt.date
        device_logs["failed_account"]=device_logs["username"].where(device_logs["status"].eq("failed"))
        observations=device_logs.groupby(["ip_address", "date"], as_index=False).agg(
            observed_start=("timestamp", "min"),
            observed_end=("timestamp", "max"),
            affected_accounts=("failed_account", lambda values: sorted(values.dropna().unique())),
        )
        for field in ("observed_start", "observed_end"):
            observations[field]=pd.to_datetime(observations[field], utc=True)

        summaries.append(results.merge(
            observations,
            on=["ip_address", "date"],
            how="left",
            sort=False,
            validate="one_to_one",
        ))

    if not summaries:
        raise NoUsableAuthRecords(
            "No authentication records contain usable device identities."
        )

    return pd.concat(summaries, ignore_index=True).sort_values(
        "anomaly_score", ascending=False, kind="stable",
    ).reset_index(drop=True)


def create_auth_alerts(
    logs:pd.DataFrame, *, source_timezones:SourceTimezones | None=None,
    trust_timestamp_utc:bool | None=None,
)->list[dict]:
    results=analyze_auth_activity(
        logs, source_timezones=source_timezones, trust_timestamp_utc=trust_timestamp_utc,
    )
    alerts=[]
    for row in results.to_dict("records"):
        brute_force=_decision(row.get("brute_force_potential"))
        password_spray=_decision(row.get("password_spray_potential"))
        accounts=row["affected_accounts"]
        account_context=f" ({', '.join(accounts[:5])}{', …' if len(accounts)>5 else ''})" if accounts else ""
        activity=(
            f"{row['failed_attempts']} of {row['total_attempts']} authentication attempts failed "
            f"({row['failure_rate']:.1f}%), affecting {row['unique_failed_users']} distinct accounts"
            f"{account_context}."
        )
        peak=f"Peak: {row['max_failed_5min']} failures in five minutes."
        if brute_force is True:
            description=f"Rapid failures concentrated on a small set of accounts. {activity} {peak}"
            alerts.append(_alert(row, "Authentication", "Possible Brute-Force Attack", "High",
                                 description, max(row["anomaly_score"], 3.0)))
        if password_spray is True:
            description=f"Failed logins were spread across multiple accounts. {activity} {peak}"
            alerts.append(_alert(row, "Authentication", "Possible Password Spray", "High",
                                 description, max(row["anomaly_score"], 3.0)))
        if brute_force is not True and password_spray is not True and auth_anomaly_decision(row) is True:
            score=row["statistical_anomaly_score"]
            description=(f"Authentication anomaly score {score:.2f}; "
                         f"{row['off_hour_attempts']} attempts occurred off-hours. {activity} {peak}")
            alerts.append(_alert(row, "Authentication", "Unusual Authentication Activity", row["risk_level"],
                                 description, score))
    return alerts


#firewall

def create_firewall_alerts(
    logs:pd.DataFrame, *, source_timezones:SourceTimezones | None=None,
    trust_timestamp_utc:bool | None=None,
)->list[dict]:
    if logs.empty:
        return []
    results=analyze_firewall_activity(
        logs, source_timezones=source_timezones, trust_timestamp_utc=trust_timestamp_utc,
    )
    alerts=[]
    for row in results.to_dict("records"):
        port_scan=_decision(row.get("possible_port_scan"))
        if port_scan is True:
            alerts.append(_alert(row, "Firewall", "Possible Port Scan", "High",
                                 f"{row['max_unique_ports_5min']} distinct ports were targeted within five minutes.", 3.0))
        elif _decision(row.get("repeated_blocks")) is True:
            alerts.append(_alert(row, "Firewall", "Repeated Blocked Connections", "Medium",
                                 f"{row['max_blocks_5min']} blocked connections occurred within five minutes.", 2.0))

        sensitive_ports=row.get("sensitive_ports")
        if isinstance(sensitive_ports, (list, tuple)) and sensitive_ports:
            services=row.get("sensitive_services")
            detail=", ".join(f"{port} ({service})" for port, service in zip(sensitive_ports, services)) if services else ", ".join(map(str, sensitive_ports))
            alerts.append(_alert(row, "Firewall", "Sensitive Service Targeted", "Medium",
                                 f"Traffic targeted sensitive ports: {detail}.", 2.0))
    return alerts


#web

def create_web_alerts(
    logs:pd.DataFrame, *, source_timezones:SourceTimezones | None=None,
    trust_timestamp_utc:bool | None=None,
)->list[dict]:
    results=analyze_web_activity(
        logs, source_timezones=source_timezones, trust_timestamp_utc=trust_timestamp_utc,
    )
    alerts=[]
    for row in results.to_dict("records"):
        if _decision(row.get("possible_auth_probe")) is True:
            alerts.append(_alert(row, "Web", "Possible Web Authentication Probe", "High",
                                 f"{row['max_failed_5min']} failed web authentication requests occurred within five minutes.", 3.0))
        if _decision(row.get("possible_path_probe")) is True:
            alerts.append(_alert(row, "Web", "Sensitive Web Paths Probed", "High",
                                 f"Requests targeted sensitive paths: {', '.join(row['sensitive_paths'])}.", 3.0))
        if _decision(row.get("possible_404_scan")) is True:
            alerts.append(_alert(row, "Web", "Possible Web Path Scan", "Medium",
                                 f"{row['not_found_requests']} HTTP 404 responses across {row['unique_404_paths']} distinct paths.", 2.0))
        if _decision(row.get("high_request_rate")) is True:
            alerts.append(_alert(row, "Web", "High Web Request Rate", "Medium",
                                 f"{row['max_requests_1min']} requests were observed within one minute.", 2.0))
    return alerts


#combine and configure alerts
def generate_alerts(
    logs:pd.DataFrame, *, source_timezones:SourceTimezones | None=None,
    trust_timestamp_utc:bool | None=None,
)->pd.DataFrame:
    alerts=[]
    for analyze in (create_auth_alerts, create_firewall_alerts, create_web_alerts):
        alerts.extend(analyze(
            logs, source_timezones=source_timezones, trust_timestamp_utc=trust_timestamp_utc,
        ))

    alert_df=pd.DataFrame(alerts, columns=ALERT_COLUMNS)
    if alert_df.empty:
        return alert_df

    #high severity first
    severity_order={"High": 3, "Medium": 2, "Low": 1}
    return (
        alert_df.assign(severity_rank=alert_df["severity"].map(severity_order))
        .sort_values(["severity_rank", "risk_score"], ascending=[False, False])
        .drop(columns="severity_rank")
        .reset_index(drop=True)
    )


def store_generated_alerts(alerts:pd.DataFrame):
    if alerts.empty:
        print("No alerts to store.")
        return

    for alert in alerts.to_dict("records"):
        result=save_or_update_alert(alert)
        title=alert.get("title", "Unknown Alert")
        ip_address=alert.get("ip_address", "unknown")
        if result=="inserted":
            print(f"New alert saved: {title} - {ip_address}")
        elif result=="updated":
            print(f"Existing alert updated: {title} - {ip_address}")
