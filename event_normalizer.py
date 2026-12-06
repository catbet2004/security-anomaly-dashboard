import json
import warnings
from collections.abc import Mapping
from datetime import date
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import numpy as np
import pandas as pd


_RESERVED_FIELDS = {"id", "event_data", "log_source", "timestamp_utc"}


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


def _timestamp_utc(raw: object, recording_source: object, source_timezones: Mapping[str, str]):
    if _missing(raw) or not isinstance(raw, (str, date, np.datetime64)):
        return pd.NaT
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", FutureWarning)
            warnings.simplefilter("error", UserWarning)
            timestamp = pd.Timestamp(raw)
        if pd.isna(timestamp):
            return pd.NaT
        if timestamp.tzinfo is None:
            # source_ip identifies the sender, not the collector that recorded the time.
            if not isinstance(recording_source, str) or recording_source not in source_timezones:
                return pd.NaT
            timestamp = timestamp.tz_localize(
                ZoneInfo(source_timezones[recording_source]), ambiguous="NaT", nonexistent="NaT",
            )
        if pd.isna(timestamp):
            return pd.NaT
        return timestamp.tz_convert("UTC").as_unit("ns")
    except (TypeError, ValueError, OverflowError, ZoneInfoNotFoundError, FutureWarning, UserWarning):
        return pd.NaT


def normalize_event(event: Mapping, *, source_timezones: Mapping[str, str] | None = None) -> dict:
    normalized = dict(event)
    for field, value in parse_event_data(event.get("event_data")).items():
        if not isinstance(field, str) or not field.strip() or field in _RESERVED_FIELDS:
            continue
        if not _missing(value) and _missing(normalized.get(field)):
            normalized[field] = value
    normalized["timestamp_utc"] = _timestamp_utc(
        normalized.get("timestamp"), event.get("log_source"), source_timezones or {},
    )
    return normalized


def normalize_events(
    events: pd.DataFrame, *, source_timezones: Mapping[str, str] | None = None,
) -> pd.DataFrame:
    if not events.columns.is_unique:
        raise ValueError("Event columns must have unique names")
    result = events.copy()
    recovered = {}
    timestamps = [pd.NaT] * len(events)
    for position, event in enumerate(events.to_dict("records")):
        normalized = normalize_event(event, source_timezones=source_timezones)
        timestamps[position] = normalized.pop("timestamp_utc")
        for field, value in normalized.items():
            if _missing(event.get(field)) and not _missing(value):
                recovered.setdefault(field, []).append((position, value))

    for field, updates in recovered.items():
        if field in result:
            column = result[field].astype(object)
        else:
            column = pd.Series(pd.NA, index=result.index, dtype=object)
        for position, value in updates:
            column.iat[position] = value
        result[field] = column
    result["timestamp_utc"] = pd.array(timestamps, dtype="datetime64[ns, UTC]")
    return result
