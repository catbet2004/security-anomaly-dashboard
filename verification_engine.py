import logging
from ipaddress import ip_address as parse_ip_address
import numpy as np
import pandas as pd
from alert_engine import AUTH_EVENT_TYPES, NoUsableAuthRecords, analyze_auth_activity
from analyzer import (
    AUTH_ANOMALY_WEIGHTS, BRUTE_FORCE_FAILURE_THRESHOLD, BRUTE_FORCE_MAX_ACCOUNTS,
    MEDIUM_ANOMALY_THRESHOLD, PASSWORD_SPRAY_ACCOUNT_THRESHOLD,
    SCOPE_COLUMNS, auth_anomaly_decision, device_scope_key,
)
from event_normalizer import SourceTimezones, normalize_events, normalize_source_metadata
from firewall_analysis import PORT_SCAN_THRESHOLD, REPEATED_BLOCKS_THRESHOLD, analyze_firewall_activity
from store_events import get_events_since, get_incident_evidence, json_safe_evidence, save_incident_verification
from web_threats import (
    AUTH_PROBE_THRESHOLD, PATH_SCAN_THRESHOLD, REQUEST_RATE_THRESHOLD, SENSITIVE_PATH_THRESHOLD,
    analyze_web_activity,
)

logger = logging.getLogger(__name__)

CATEGORY_EVENTS = {
    "Authentication": AUTH_EVENT_TYPES,
    "Firewall": {"firewall_block"},
    "Web": {"web_request"},
}

DETECTION_RULES = {
    "Possible Brute-Force Attack": ("Authentication", "brute_force_potential"),
    "Possible Password Spray": ("Authentication", "password_spray_potential"),
    "Unusual Authentication Activity": ("Authentication", "statistical_anomaly_score"),
    "Possible Port Scan": ("Firewall", "possible_port_scan"),
    "Repeated Blocked Connections": ("Firewall", "repeated_blocks"),
    "Sensitive Service Targeted": ("Firewall", "sensitive_ports"),
    "Possible Web Authentication Probe": ("Web", "possible_auth_probe"),
    "Sensitive Web Paths Probed": ("Web", "possible_path_probe"),
    "Possible Web Path Scan": ("Web", "possible_404_scan"),
    "High Web Request Rate": ("Web", "high_request_rate"),
}


def _normalize_ip(value):
    if not isinstance(value, str):
        return None
    try:
        return str(parse_ip_address(value.strip()))
    except ValueError:
        return None


def _rule_decision(value):
    if isinstance(value, (bool, np.bool_)):
        return bool(value)
    return None


def _summary_decision(row, field):
    if field == "sensitive_ports":
        ports = row.get(field)
        if isinstance(ports, list):
            if ports:
                return True
            if row.get("port_coverage") == 1:
                return False
        return None
    if field == "statistical_anomaly_score":
        return auth_anomaly_decision(row)
    return _rule_decision(row.get(field))


def _describe_metrics(row, field):
    def metric(key):
        value = row.get(key)
        return "unavailable" if value is None else value

    def listed(key):
        values = row.get(key)
        return "unavailable" if values is None else ", ".join(map(str, values)) or "none"

    if field == "brute_force_potential":
        return (f"Peak of {metric('max_failed_5min')} failures in five minutes; trigger: "
                f"≥{BRUTE_FORCE_FAILURE_THRESHOLD} in five minutes across ≤{BRUTE_FORCE_MAX_ACCOUNTS} accounts.")
    if field == "password_spray_potential":
        return (f"{metric('unique_failed_users')} distinct accounts with failed logins; "
                f"daily trigger: ≥{PASSWORD_SPRAY_ACCOUNT_THRESHOLD}.")
    if field == "statistical_anomaly_score":
        score = row.get(field)
        score_text = "unavailable" if score is None else f"{score:.2f}"
        return (f"Statistical anomaly score {score_text}, overall risk {metric('risk_level')}, "
                f"{metric('failed_attempts')}/{metric('total_attempts')} failed attempts; "
                f"trigger: Medium/High risk and statistical score ≥{MEDIUM_ANOMALY_THRESHOLD:g}, "
                "excluding brute-force and password-spray bonuses.")
    if field == "sensitive_ports":
        return (f"Sensitive ports: {listed('sensitive_ports')}; destination port recorded for "
                f"{metric('blocks_with_port')}/{metric('total_blocks')} blocks. Trigger: any sensitive port.")
    if field == "possible_path_probe":
        return (f"Sensitive paths: {listed('sensitive_paths')}; patterns: {listed('sensitive_path_patterns')}; "
                f"paths recorded for {metric('requests_with_path')}/{metric('total_requests')} requests. "
                f"Trigger: ≥{SENSITIVE_PATH_THRESHOLD} distinct paths and patterns.")
    key, units, threshold = {
        "possible_port_scan": ("max_unique_ports_5min", "distinct ports in five minutes", PORT_SCAN_THRESHOLD),
        "repeated_blocks": ("max_blocks_5min", "blocks in five minutes", REPEATED_BLOCKS_THRESHOLD),
        "possible_auth_probe": ("max_failed_5min", "HTTP 401/403 responses in five minutes", AUTH_PROBE_THRESHOLD),
        "possible_404_scan": ("unique_404_paths", "distinct paths with HTTP 404 responses", PATH_SCAN_THRESHOLD),
        "high_request_rate": ("max_requests_1min", "requests in one minute", REQUEST_RATE_THRESHOLD),
    }[field]
    coverage = ""
    if field == "possible_port_scan":
        coverage = f" Port recorded for {metric('blocks_with_port')}/{metric('total_blocks')} blocks."
    elif field in ("possible_auth_probe", "possible_404_scan"):
        coverage = f" Status recorded for {metric('requests_with_status')}/{metric('total_requests')} requests."
        if field == "possible_404_scan":
            coverage += f" Path recorded for {metric('requests_with_path')}/{metric('total_requests')} requests."
    return f"Observed {metric(key)} {units}; trigger: ≥{threshold}.{coverage}"


def _device_scope_key(record):
    return device_scope_key(record)


def _analyze_window(events, category, source_ip, source_timezones, incident_scope):
    #only trust stored UTC times
    logs = normalize_events(events, trust_timestamp_utc=True)
    same_device = pd.Series(
        [_device_scope_key(row) == incident_scope for row in logs.to_dict("records")],
        index=logs.index,
        dtype=bool,
    )
    logs = logs.loc[same_device].copy()
    for column in ("event_type", "ip_address"):
        if column not in logs:
            logs[column] = None
    event_types = logs["event_type"].map(lambda v: v.strip() if isinstance(v, str) else "")
    logs["event_type"] = event_types
    ips = logs["ip_address"].map(_normalize_ip)
    known_category = event_types.isin(CATEGORY_EVENTS[category])
    potential_target = ips.eq(source_ip) | ips.isna()
    is_auth = category == "Authentication"

    #auth uses all IPs on this device; other rules use the target IP
    possible = known_category | event_types.eq("")
    candidates = possible if is_auth else possible & potential_target
    eligible = candidates & known_category & ips.notna() & logs["timestamp_utc"].notna()
    logs = logs.loc[eligible].copy()
    logs["ip_address"] = ips.loc[eligible].to_numpy()
    logs["timestamp"] = logs["timestamp_utc"]
    summaries = pd.DataFrame()
    if not logs.empty:
        if is_auth:
            for column in ("username", "status"):
                if column not in logs:
                    logs[column] = None
            try:
                summaries = analyze_auth_activity(
                    logs, source_timezones=source_timezones, trust_timestamp_utc=True,
                )
            except NoUsableAuthRecords:
                pass
        else:
            analyzer = analyze_firewall_activity if category == "Firewall" else analyze_web_activity
            summaries = analyzer(logs, source_timezones=source_timezones, trust_timestamp_utc=True)

    total_field = {"Authentication": "total_attempts", "Firewall": "total_blocks", "Web": "total_requests"}[category]
    matching = summaries
    comparison_count = peer_sources = events_checked = 0
    comparison_has_variation = False
    if not summaries.empty:
        summary_ips = summaries["ip_address"].map(_normalize_ip)
        matching = summaries.loc[summary_ips.eq(source_ip)]
        events_checked = int(matching[total_field].sum())
        if is_auth:
            comparison_count = int(summaries[total_field].sum())
            peer_sources = summary_ips[summary_ips.ne(source_ip)].nunique()
            #check if the scored features vary
            feature_values = summaries.reindex(columns=list(AUTH_ANOMALY_WEIGHTS))
            comparison_has_variation = bool(feature_values.nunique().gt(1).any())
    return (
        json_safe_evidence(matching.to_dict("records")), events_checked, comparison_count, peer_sources,
        comparison_has_variation,
        int((possible & potential_target).sum()) - events_checked,
        int(candidates.sum()) - comparison_count if is_auth else 0,
    )


def _evaluate_window(rows, field, peer_sources, comparison_has_variation, rejected_target, rejected_comparison):
    if not rows:
        return ("Insufficient Evidence", "missing_evidence",
                "No usable summaries matched this device, source, IP and category.")

    decisions = [_summary_decision(row, field) for row in rows]
    is_anomaly = field == "statistical_anomaly_score"
    if is_anomaly and not peer_sources:
        return ("Insufficient Evidence", "insufficient_comparison_data",
                "Authentication anomaly scoring needs usable observations from at least one other source IP.")
    #discarded rows can change the rule outcome
    if ((is_anomaly and rejected_comparison)
            or (rejected_target and (field == "brute_force_potential" or True not in decisions))):
        return ("Insufficient Evidence", "rejected_records",
                "Discarded or unclassifiable records could change the rule outcome.")
    if True in decisions:
        return "Still Detected", "rule_triggered", "The rule triggered in at least one matching summary."
    if None in decisions:
        return "Insufficient Evidence", "missing_evidence", "At least one matching summary lacks required rule evidence."
    if is_anomaly and not comparison_has_variation:
        return ("Insufficient Evidence", "insufficient_comparison_data",
                "The scored authentication metrics did not vary across the comparison summaries, "
                "so a low score is inconclusive.")
    return ("Not Detected", "rule_not_triggered",
            "The rule did not trigger in any matching summary. This does not confirm the underlying issue was fixed.")


def verify_incident(incident: dict, minutes: int = 10, *, source_timezones: SourceTimezones | None = None):
    """Verify an incident in a device-specific UTC window."""
    duration = pd.Timedelta(minutes=minutes)
    if pd.isna(duration) or duration <= pd.Timedelta(0):
        raise ValueError("Minutes must be positive.")
    alert_id, title, category = int(incident["id"]), incident["title"], incident["category"]
    source_ip = _normalize_ip(incident.get("ip_address"))
    incident_scope = _device_scope_key(incident)
    metadata = normalize_source_metadata(incident)
    checked_at = pd.Timestamp.now(tz="UTC")
    window_start = checked_at - duration
    previous_evidence = get_incident_evidence(alert_id)
    current_evidence = []
    events_checked = comparison_count = peer_sources = rejected_target = rejected_comparison = 0
    result = "Insufficient Evidence"
    rule = DETECTION_RULES.get(title) if isinstance(title, str) else None
    if rule is None or not isinstance(category, str) or category != rule[0]:
        reason_code, explanation = "unsupported_rule", "The incident title is not supported for this category."
    elif source_ip is None:
        reason_code, explanation = "invalid_ip", "This incident has no valid source IP to verify."
    elif incident_scope is None:
        reason_code = "invalid_device_identity"
        explanation = "This incident has no usable device and source identity."
    else:
        events = get_events_since(window_start, checked_at)
        if events.empty:
            reason_code, explanation = "missing_evidence", "No events with a normalized UTC timestamp were found in the window."
        else:
            field = rule[1]
            try:
                (current_evidence, events_checked, comparison_count, peer_sources, comparison_has_variation,
                 rejected_target, rejected_comparison) = _analyze_window(
                    events, category, source_ip, source_timezones, incident_scope,
                )
                result, reason_code, explanation = _evaluate_window(
                    current_evidence, field, peer_sources, comparison_has_variation, rejected_target, rejected_comparison,
                )
                for row in current_evidence:
                    prefix = f" UTC date {row['date']}: " if row.get("date") else " "
                    explanation += prefix + _describe_metrics(row, field)
            except Exception:
                logger.exception("Verification analysis failed for incident %d (%s)", alert_id, category)
                result, reason_code = "Insufficient Evidence", "analysis_error"
                explanation = "Processing failed while evaluating the detection rule. See the application logs."

    if rule in (("Authentication", "password_spray_potential"), ("Authentication", "statistical_anomaly_score")):
        explanation += (" This rule uses UTC-day summaries, but verification includes only events inside "
                        "the observation window. A negative result here does not rule out the original daily finding.")
    if incident_scope is not None and incident_scope[2] == "legacy":
        explanation += (" Verification is limited to the legacy single-device stream; "
                        "physical device identity is unconfirmed.")

    #stored events don't prove full coverage
    explanation += (" Only stored events with normalized timestamps and matching "
                    "device identity were evaluated; source coverage is not independently confirmed.")
    details = (f"{explanation} Reason: {reason_code}. "
               f"Observation window ({duration.total_seconds() / 60:g} minutes): "
               f"{window_start.isoformat()} to {checked_at.isoformat()}. "
               f"Usable events for this device and IP: {events_checked}; "
               f"potentially related discarded events: {rejected_target}.")
    if isinstance(category, str) and category == "Authentication":
        details += (f" Authentication comparison population: {comparison_count} usable events (including this IP), "
                    f"{peer_sources} other source IPs, {rejected_comparison} potentially relevant discarded events.")
    save_incident_verification(
        alert_id=alert_id, result=result, details=details, events_checked=events_checked, checked_at=checked_at,
    )
    return {
        "alert_id": alert_id,
        "incident": title,
        "category": category,
        "ip_address": source_ip,
        **{field: metadata[field] for field in SCOPE_COLUMNS},
        "result": result,
        "reason_code": reason_code,
        "details": details,
        "events_checked": events_checked,
        "comparison_event_count": comparison_count,
        "observation_minutes": duration.total_seconds() / 60,
        "previous_evidence": previous_evidence,
        "current_evidence": current_evidence,
        "window_start": str(window_start),
        "fix_attempted_at": None,
        "checked_at": str(checked_at),
    }
