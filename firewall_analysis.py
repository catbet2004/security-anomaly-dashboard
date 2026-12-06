from collections import Counter
from collections.abc import Mapping
from datetime import date
from ipaddress import ip_address as parse_ip_address
from numbers import Real
import re
import warnings

from dateutil.tz import tzlocal
import numpy as np
import pandas as pd

from event_normalizer import normalize_events

SENSITIVE_PORTS={
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    3389: "RDP",
    5900: "VNC",
}

REQUIRED_FIELDS={"event_type", "timestamp", "ip_address"}
LOCAL_RECORDING_SOURCES={"local"}
PORT_SCAN_THRESHOLD=10
RESULT_COLUMNS=[
    "ip_address", "total_blocks", "blocks_with_port", "port_coverage", "unique_ports", "max_blocks_5min",
    "max_unique_ports_5min", "possible_port_scan", "repeated_blocks", "targeted_ports",
    "targeted_ports_5min", "sensitive_ports", "sensitive_services",
]


def _valid_ip(value):
    if not isinstance(value, str):
        return None
    try:
        return str(parse_ip_address(value.strip()))
    except ValueError:
        return None


def _valid_port(value):
    if isinstance(value, str):
        digits=value.strip()
        if not re.fullmatch(r"[0-9]+", digits):
            return None
        digits=digits.lstrip("0") or "0"
        if len(digits)>5:
            return None
        value=int(digits)
    if isinstance(value, (bool, np.bool_)) or not isinstance(value, Real):
        return None
    if 1<=value<=65535 and value==int(value):
        return int(value)
    return None


def _legacy_local_timestamp(value, local_zone):
    #old collector timestamps were recorded in local time w/o an offset
    if not isinstance(value, (str, date, np.datetime64)):
        return pd.NaT
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", FutureWarning)
            warnings.simplefilter("error", UserWarning)
            timestamp=pd.Timestamp(value)
        if pd.isna(timestamp) or timestamp.tzinfo is not None:
            return pd.NaT
        timestamp=timestamp.tz_localize(local_zone, ambiguous="NaT", nonexistent="NaT")
        if pd.isna(timestamp):
            return pd.NaT
        return timestamp.tz_convert("UTC").as_unit("ns")
    except (ValueError, TypeError, OverflowError, FutureWarning, UserWarning):
        return pd.NaT


def clean_firewall_logs(
    logs:pd.DataFrame, *, source_timezones:Mapping[str, str] | None=None,
)->pd.DataFrame:
    #recover fields stored in SQLite JSON before checking what's missing
    firewall_logs=normalize_events(logs, source_timezones=source_timezones)
    if firewall_logs.empty:
        return firewall_logs
    missing_fields=REQUIRED_FIELDS-set(firewall_logs.columns)
    if missing_fields:
        missing=", ".join(sorted(missing_fields))
        raise ValueError(f"Missing required firewall event fields: {missing}")

    firewall_logs=firewall_logs[firewall_logs["event_type"].eq("firewall_block")].copy()
    firewall_logs["ip_address"]=firewall_logs["ip_address"].map(_valid_ip)
    firewall_logs=firewall_logs.dropna(subset=["ip_address"])

    #only use the host timezone for known recorders that use the local clock
    if source_timezones is None and "log_source" in firewall_logs.columns:
        local_source=firewall_logs["log_source"].isin(LOCAL_RECORDING_SOURCES)
        missing_time=firewall_logs["timestamp_utc"].isna() & local_source
        local_zone=tzlocal()
        fallback=[
            _legacy_local_timestamp(value, local_zone)
            for value in firewall_logs.loc[missing_time, "timestamp"]
        ]
        firewall_logs.loc[missing_time, "timestamp_utc"]=pd.array(fallback, dtype="datetime64[ns, UTC]")

    firewall_logs=firewall_logs.dropna(subset=["timestamp_utc"]).copy()

    #bad or missing ports don't erase the firewall block itself
    ports=firewall_logs.get("destination_port", pd.Series(None, index=firewall_logs.index, dtype=object))
    firewall_logs["destination_port"]=pd.array(ports.map(_valid_port), dtype="Int64")
    return firewall_logs.reset_index(drop=True)


def _five_minute_peaks(group:pd.DataFrame)->tuple[int, list[int], int]:
    timestamps=group["timestamp_utc"].tolist()
    ports=group["destination_port"].tolist()
    five_minutes=pd.Timedelta(minutes=5)
    port_counts=Counter()
    left=0
    max_blocks=0
    max_ports=0
    max_possible_ports=0
    unknown_ports=0
    peak_start=peak_end=0

    #count blocks and different ports in the same rolling window
    for right, timestamp in enumerate(timestamps):
        cutoff=timestamp-five_minutes
        while timestamps[left]<=cutoff:
            port=ports[left]
            if port is pd.NA:
                unknown_ports-=1
            else:
                port_counts[port]-=1
                if port_counts[port]==0:
                    del port_counts[port]
            left+=1

        port=ports[right]
        if port is pd.NA:
            unknown_ports+=1
        else:
            port_counts[port]+=1
        max_blocks=max(max_blocks, right-left+1)
        #each unknown port can add at most one distinct port to this window
        max_possible_ports=max(max_possible_ports, len(port_counts)+unknown_ports)
        if len(port_counts)>max_ports:
            max_ports=len(port_counts)
            peak_start, peak_end=left, right+1

    peak_ports=sorted({port for port in ports[peak_start:peak_end] if port is not pd.NA})
    return max_blocks, peak_ports, max_possible_ports


def analyze_firewall_activity(
    logs:pd.DataFrame, *, source_timezones:Mapping[str, str] | None=None,
)->pd.DataFrame:
    firewall_logs=clean_firewall_logs(logs, source_timezones=source_timezones)
    if firewall_logs.empty:
        return pd.DataFrame(columns=RESULT_COLUMNS)

    results=[]
    for ip_address, group in firewall_logs.groupby("ip_address"):
        group=group.sort_values("timestamp_utc", kind="stable")
        known_ports=group["destination_port"].dropna()
        targeted_ports=sorted(known_ports.unique().tolist())
        max_blocks_5min, targeted_ports_5min, max_possible_ports=_five_minute_peaks(group)
        sensitive_ports=[port for port in targeted_ports if port in SENSITIVE_PORTS]
        has_port_evidence=bool(targeted_ports)

        #leave the scan result unknown if missing ports could change it
        possible_port_scan=None
        if len(targeted_ports_5min)>=PORT_SCAN_THRESHOLD:
            possible_port_scan=True
        elif has_port_evidence and max_possible_ports<PORT_SCAN_THRESHOLD:
            possible_port_scan=False

        #None means no port evidence, [] means ports were seen but none were sensitive
        results.append({
            "ip_address": ip_address,
            "total_blocks": len(group),
            "blocks_with_port": len(known_ports),
            "port_coverage": len(known_ports)/len(group),
            "unique_ports": len(targeted_ports) if has_port_evidence else None,
            "max_blocks_5min": max_blocks_5min,
            "max_unique_ports_5min": len(targeted_ports_5min) if has_port_evidence else None,
            "possible_port_scan": possible_port_scan,
            "repeated_blocks": max_blocks_5min>=10,
            "targeted_ports": targeted_ports if has_port_evidence else None,
            "targeted_ports_5min": targeted_ports_5min if has_port_evidence else None,
            "sensitive_ports": sensitive_ports if has_port_evidence else None,
            "sensitive_services": [SENSITIVE_PORTS[port] for port in sensitive_ports] if has_port_evidence else None,
        })

    summary=pd.DataFrame(results, columns=RESULT_COLUMNS)
    for column in ("unique_ports", "max_unique_ports_5min"):
        summary[column]=summary[column].astype("Int64")
    return summary

