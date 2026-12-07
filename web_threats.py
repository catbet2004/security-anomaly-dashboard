from ipaddress import ip_address as parse_ip_address
from numbers import Real
import posixpath
import re
from urllib.parse import unquote, urlsplit

import pandas as pd

from analyzer import SCOPE_COLUMNS, device_partitions
from event_normalizer import SourceTimezones, normalize_events

SENSITIVE_PATHS={
    "/admin",
    "/login",
    "/wp-admin",
    "/phpmyadmin",
    "/.env",
    "/.git",
    "/config",
    "/backup",
}
AUTH_PROBE_THRESHOLD=5
SENSITIVE_PATH_THRESHOLD=2
PATH_SCAN_THRESHOLD=10
REQUEST_RATE_THRESHOLD=60
REQUIRED_FIELDS={"event_type", "timestamp", "ip_address"}
RESULT_COLUMNS=[
    "ip_address", "total_requests", "requests_with_status", "requests_with_path",
    "failed_auth_requests", "not_found_requests", "unique_paths", "unique_404_paths",
    "max_requests_1min", "max_failed_5min", "sensitive_paths", "sensitive_path_patterns",
    "not_found_paths", "possible_auth_probe", "possible_path_probe", "possible_404_scan",
    "high_request_rate", "observed_start", "observed_end",
    *SCOPE_COLUMNS,
]


def _valid_ip(value):
    if not isinstance(value, str):
        return None
    try:
        return str(parse_ip_address(value.strip()))
    except ValueError:
        return None


def _http_status(value):
    if isinstance(value, str):
        value=value.strip()
        if not re.fullmatch(r"[0-9]{3}", value):
            return None
        value=int(value)
    if isinstance(value, Real) and 100<=value<=599 and value==int(value):
        return int(value)
    return None


def _request_path(value):
    if not isinstance(value, str):
        return None
    value=value.strip()
    if value.lower().startswith(("http://", "https://")):
        try:
            url=urlsplit(value)
        except ValueError:
            return None
        if not url.netloc:
            return None
        path=url.path or "/"
    else:
        path=value.split("#", 1)[0].split("?", 1)[0]
    if not path.startswith("/"):
        return None

    #remove query strings and normalize encoded path segments for matching
    try:
        decoded=unquote(path, errors="strict")
    except UnicodeError:
        return None
    if any(ord(char)<32 or ord(char)==127 for char in decoded):
        return None
    return posixpath.normpath("/"+decoded.lstrip("/"))


def clean_web_logs(
    logs:pd.DataFrame, *, source_timezones:SourceTimezones | None=None,
    trust_timestamp_utc:bool | None=None,
)->pd.DataFrame:
    if trust_timestamp_utc is None:
        trust_timestamp_utc="timestamp_utc" in logs.columns

    #recover fields from SQLite JSON before checking what's missing
    web_logs=normalize_events(
        logs,
        source_timezones=source_timezones,
        local_recording_fallback=True,
        trust_timestamp_utc=trust_timestamp_utc,
    )
    if web_logs.empty:
        return web_logs
    missing_fields=REQUIRED_FIELDS-set(web_logs.columns)
    if missing_fields:
        missing=", ".join(sorted(missing_fields))
        raise ValueError(f"Missing required web event fields: {missing}")

    web_logs=web_logs[web_logs["event_type"].eq("web_request")].copy()
    original_count=len(web_logs)

    web_logs["ip_address"]=web_logs["ip_address"].map(_valid_ip)

    web_logs=web_logs.dropna(
        subset=["timestamp_utc", "ip_address"]
    ).copy()

    if original_count>0 and web_logs.empty:
        raise ValueError(
            "No web events contain valid normalized "
            "timestamps and IP addresses."
        )

    #older syslog web events stored the status under source_code
    missing=pd.Series(None, index=web_logs.index, dtype=object)
    primary=web_logs.get("status_code", missing).map(_http_status)
    legacy=web_logs.get("source_code", missing).map(_http_status)
    web_logs["http_status_code"]=pd.array(primary.where(primary.notna(), legacy), dtype="Int64")
    web_logs["normalized_path"]=web_logs.get("path", missing).map(_request_path)
    return web_logs.reset_index(drop=True)


def _max_in_window(mask:pd.Series, timestamps:pd.Series, window:str)->int:
    return int(pd.Series(mask.to_numpy(dtype=int), index=timestamps).rolling(window).sum().max())


def analyze_web_activity(
    logs:pd.DataFrame, *, source_timezones:SourceTimezones | None=None,
    trust_timestamp_utc:bool | None=None,
)->pd.DataFrame:
    web_logs=clean_web_logs(
        logs,
        source_timezones=source_timezones,
        trust_timestamp_utc=trust_timestamp_utc,
    )
    if web_logs.empty:
        return pd.DataFrame(columns=RESULT_COLUMNS)

    results=[]
    for scope, device_logs in device_partitions(web_logs):
        for ip_address, group in device_logs.groupby("ip_address"):
            group=group.sort_values("timestamp_utc", kind="stable")
            timestamps=group["timestamp_utc"]
            status=group["http_status_code"]
            paths=group["normalized_path"]
            missing_status=status.isna()
            auth_failures=status.isin([401, 403])
            not_found=status.eq(404).fillna(False)
            known_statuses=int(status.count())
            known_paths=int(paths.count())

            #rate checks still work when the request has no status or path
            max_requests_1min=_max_in_window(pd.Series(1, index=group.index), timestamps, "1min")
            max_failed_5min=_max_in_window(auth_failures, timestamps, "5min")
            possible_auth_probe=None
            if max_failed_5min>=AUTH_PROBE_THRESHOLD:
                possible_auth_probe=True
            elif known_statuses and _max_in_window(auth_failures | missing_status, timestamps, "5min")<AUTH_PROBE_THRESHOLD:
                possible_auth_probe=False

            #match whole path segments, not lookalikes like /administrator
            requested_paths=set(paths.dropna())
            sensitive_paths=[]
            sensitive_patterns=set()
            for path in sorted(requested_paths):
                patterns={"/"+segment for segment in path.casefold().split("/")} & SENSITIVE_PATHS
                if patterns:
                    sensitive_paths.append(path)
                    sensitive_patterns.update(patterns)
            possible_path_probe=None

            if len(sensitive_patterns)>=SENSITIVE_PATH_THRESHOLD and len(sensitive_paths)>=SENSITIVE_PATH_THRESHOLD:
                possible_path_probe=True

            elif known_paths==len(group):
                possible_path_probe=False

            #only count distinct paths tied to observed 404 responses
            not_found_requests=int(not_found.sum())
            not_found_paths=sorted(set(paths[not_found].dropna()))
            has_404_path_evidence=bool(known_statuses) and (not_found_requests==0 or bool(not_found_paths))
            possible_404_scan=None
            if len(not_found_paths)>=PATH_SCAN_THRESHOLD:
                possible_404_scan=True
            else:
                #unknown statuses or paths can only add candidates, not confirmed 404s
                candidates=paths[not_found | missing_status]
                max_404_paths=candidates.nunique()+int(candidates.isna().sum())
                if has_404_path_evidence and max_404_paths<PATH_SCAN_THRESHOLD:
                    possible_404_scan=False

            results.append({
                **scope,
                "ip_address": ip_address,
                "observed_start": timestamps.iloc[0],
                "observed_end": timestamps.iloc[-1],
                "total_requests": len(group),
                "requests_with_status": known_statuses,
                "requests_with_path": known_paths,
                "failed_auth_requests": int(auth_failures.sum()) if known_statuses else None,
                "not_found_requests": not_found_requests if known_statuses else None,
                "unique_paths": len(requested_paths) if known_paths else None,
                "unique_404_paths": len(not_found_paths) if has_404_path_evidence else None,
                "max_requests_1min": max_requests_1min,
                "max_failed_5min": max_failed_5min if known_statuses else None,
                "sensitive_paths": sensitive_paths if known_paths else None,
                "sensitive_path_patterns": sorted(sensitive_patterns) if known_paths else None,
                "not_found_paths": not_found_paths if has_404_path_evidence else None,
                "possible_auth_probe": possible_auth_probe,
                "possible_path_probe": possible_path_probe,
                "possible_404_scan": possible_404_scan,
                "high_request_rate": max_requests_1min>=REQUEST_RATE_THRESHOLD,
            })

    summary=pd.DataFrame(results, columns=RESULT_COLUMNS)
    for column in ("failed_auth_requests", "not_found_requests", "unique_paths", "unique_404_paths", "max_failed_5min"):
        summary[column]=summary[column].astype("Int64")
    return summary
