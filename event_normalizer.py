import json
import re
import warnings
from collections.abc import Mapping
from datetime import date, tzinfo
from ipaddress import ip_address
from numbers import Integral
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dateutil.tz import tzlocal
import numpy as np
import pandas as pd


SourceTimezones = Mapping[str, str | tzinfo]

NORMALIZED_METADATA_FIELDS = (
    "host_id", "hostname", "collector_host", "source_type", "source_id", "external_event_id",
    "recording_source", "ingested_at", "destination_ip", "direction", "source_timestamp", "raw_message",
)
_IDENTITY_FIELDS = ("host_id", "source_id", "external_event_id")
_RESERVED_FIELDS = {"id", "event_data", "log_source", "source_type", "timestamp_utc", "hostname", "affected_host", "collector_host", "ingested_at", "recording_source", *_IDENTITY_FIELDS}
_LEGACY_IP_FIELDS = ("ip_address", "source_ip")
_SOURCE_TYPES = {
    "local": "local", "localmonitor": "local", "locallogs": "local",
    "remotesyslog": "remote_syslog", "syslog": "remote_syslog",
    "elasticsearch": "elasticsearch", "elastic": "elasticsearch", "elk": "elasticsearch", "wazuh": "wazuh",
}
_DIRECTIONS = {
    "in": "inbound", "inbound": "inbound", "ingress": "inbound",
    "out": "outbound", "outbound": "outbound", "egress": "outbound",
    "forward": "forwarded", "forwarded": "forwarded",
}
_MONTH = r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"
_COMPLETE_DATE = re.compile(
    rf"(?<!\d)(?:\d{{4}}[-/.]\d{{1,2}}[-/.]\d{{1,2}}|\d{{1,2}}[-/.]\d{{1,2}}[-/.]\d{{4}}|\d{{8}})(?!\d)"
    rf"|\b(?:{_MONTH}[\s-]+\d{{1,2}}[,\s-]+\d{{4}}|\d{{1,2}}[\s-]+{_MONTH}[\s-]+\d{{4}})\b",
    re.IGNORECASE,
)


def _json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError(f"Invalid JSON constant: {value}")


def parse_event_data(value: object) -> dict:
    if isinstance(value, Mapping):
        return dict(value)
    if not isinstance(value, str):
        return {}
    try:
        parsed = json.loads(value, object_pairs_hook=_json_object, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _missing(value: object) -> bool:
    if isinstance(value, str):
        return not value.strip()
    return pd.api.types.is_scalar(value) and bool(pd.isna(value))


def _text(value):
    return value.strip() if isinstance(value, str) and value.strip() else None


def _identifier(value):
    if isinstance(value, str) and value.strip():
        return value
    if isinstance(value, Integral) and not isinstance(value, (bool, np.bool_)):
        return int(value)
    return None


def normalize_ip(value: object) -> str | None:
    text = _text(value)
    if text is None:
        return None
    try:
        return str(ip_address(text))
    except ValueError:
        return None


def _source_type(value):
    text = _text(value)
    return _SOURCE_TYPES.get(re.sub(r"[\s_-]+", "", text.casefold())) if text else None


def _timestamp_utc(
    raw: object, recording_source: object, source_timezones: SourceTimezones,
    unlabelled_timezone: str | tzinfo | None,
):
    if _missing(raw) or not isinstance(raw, (str, date, np.datetime64)):
        return pd.NaT
    if isinstance(raw, str) and not _COMPLETE_DATE.search(raw):
        return pd.NaT
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", FutureWarning)
            warnings.simplefilter("error", UserWarning)
            timestamp = pd.Timestamp(raw)
        if pd.isna(timestamp):
            return pd.NaT
        if timestamp.tzinfo is None:
            if _missing(recording_source):
                zone = unlabelled_timezone
            elif isinstance(recording_source, str):
                zone = source_timezones.get(recording_source)
            else:
                return pd.NaT
            if isinstance(zone, str):
                zone = ZoneInfo(zone)
            if not isinstance(zone, tzinfo):
                return pd.NaT
            timestamp = timestamp.tz_localize(zone, ambiguous="NaT", nonexistent="NaT")
        if pd.isna(timestamp):
            return pd.NaT
        return timestamp.tz_convert("UTC").as_unit("ns")
    except (TypeError, ValueError, OverflowError, ZoneInfoNotFoundError, FutureWarning, UserWarning):
        return pd.NaT


def normalize_source_metadata(event: Mapping) -> dict:
    observed_raw = event.get("source_timestamp")
    if _missing(observed_raw):
        observed_raw = event.get("timestamp")
    if (not isinstance(observed_raw, (str, date, np.datetime64, Integral))
            or isinstance(observed_raw, (bool, np.bool_)) or _missing(observed_raw)):
        observed_raw = None
    ingested_at = _timestamp_utc(event.get("ingested_at"), None, {}, None)
    destination = event.get("destination_ip")
    if _missing(destination):
        destination = event.get("destination_address")  
    direction = _text(event.get("direction"))
    raw_message = event.get("raw_message")
    return {
        **{field: _identifier(event.get(field)) for field in _IDENTITY_FIELDS},
        "hostname": _text(event.get("hostname")) or _text(event.get("affected_host")),
        "collector_host": _text(event.get("collector_host")),
        "source_type": _source_type(event.get("source_type")) or _source_type(event.get("log_source")),
        "recording_source": _text(event.get("recording_source")),
        "ingested_at": ingested_at if pd.notna(ingested_at) else None,
        "destination_ip": normalize_ip(destination),
        "direction": _DIRECTIONS.get(direction.casefold()) if direction else None,
        "source_timestamp": observed_raw,
        "raw_message": None if _missing(raw_message) else raw_message,
    }


def _timezone_source(event, source_timezones):
    legacy_source = event.get("log_source")
    source_type = event.get("source_type")
    explicit_type = _source_type(source_type)
    if not _missing(legacy_source):
        legacy_type = _source_type(legacy_source)
    
        if explicit_type and legacy_type and explicit_type != legacy_type:
            return explicit_type
        if isinstance(legacy_source, str) and legacy_source in source_timezones:
            return legacy_source
        return legacy_type or legacy_source
    return explicit_type or source_type


def normalize_event(
    event: Mapping, *, source_timezones: SourceTimezones | None = None,
    unlabelled_timezone: str | tzinfo | None = None,
    trust_timestamp_utc: bool = False,
) -> dict:
   
    normalized = dict(event)
    for field, value in parse_event_data(event.get("event_data")).items():
        if not isinstance(field, str) or not field.strip() or field.strip().casefold() in _RESERVED_FIELDS:
            continue
        if field == "timestamp" and field in event:
            continue
        if not _missing(value) and _missing(normalized.get(field)):
            normalized[field] = value
        if field == "hostname" and _text(event.get("affected_host")):
            continue  
        if not _missing(value) and _missing(normalized.get(field)):
            normalized[field] = value
    normalized.update(normalize_source_metadata(normalized))
    for field in _LEGACY_IP_FIELDS:
        if field in normalized:
            normalized[field] = normalize_ip(normalized[field])
    if trust_timestamp_utc:
        normalized["timestamp_utc"] = _timestamp_utc(event.get("timestamp_utc"), None, {}, None)
    else:
        
        legacy_fallback = None if normalized["recording_source"] else unlabelled_timezone
        timezones = source_timezones or {}
        normalized["timestamp_utc"] = _timestamp_utc(
            normalized.get("timestamp"), _timezone_source(event, timezones), timezones, legacy_fallback,
        )
    return normalized


def normalize_events(
    events: pd.DataFrame, *, source_timezones: SourceTimezones | None = None,
    local_recording_fallback: bool = False, unlabelled_timezone: str | tzinfo | None = None,
    trust_timestamp_utc: bool = False,
) -> pd.DataFrame:

    if source_timezones is not None:
        unlabelled_timezone = None
    elif local_recording_fallback:
        
        source_timezones = {"local": tzlocal()}
    if not events.columns.is_unique:
        raise ValueError("Event columns must have unique names")
    result = events.copy()
    recovered = {}
    standardized = {name: [None] * len(events) 
    for name in (*NORMALIZED_METADATA_FIELDS, *_LEGACY_IP_FIELDS)}
    timestamps = [pd.NaT] * len(events)
    for position, event in enumerate(events.to_dict("records")):
        normalized = normalize_event(
            event, source_timezones=source_timezones, unlabelled_timezone=unlabelled_timezone,
            trust_timestamp_utc=trust_timestamp_utc,
        )
        timestamps[position] = normalized.pop("timestamp_utc")
        for field, value in normalized.items():
            if field in standardized:
                standardized[field][position] = value
            elif _missing(event.get(field)) and not _missing(value):
                recovered.setdefault(field, []).append((position, value))

    for field, updates in recovered.items():
        if field in result:
            column = result[field].astype(object)
        else:
            column = pd.Series(pd.NA, index=result.index, dtype=object)
        for position, value in updates:
            column.iat[position] = value
        result[field] = column
    for field, values in standardized.items():
        result[field] = pd.array(values, dtype=object)
    result["timestamp_utc"] = pd.array(timestamps, dtype="datetime64[ns, UTC]")
    return result
