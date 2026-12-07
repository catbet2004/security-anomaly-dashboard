import logging
import time
from collections import deque
from dataclasses import dataclass
from ipaddress import ip_address

import pandas as pd

from alert_engine import AUTH_EVENT_TYPES, generate_alerts
from analyzer import device_partitions
from event_normalizer import SourceTimezones, normalize_events, normalize_source_metadata
from store_events import (
    get_events_since,
    get_last_event_id,
    get_security_alerts,
    get_security_events_after_id,
    mark_stale_alerts_inactive,
    save_last_event_id,
    save_or_update_alert,
)

CHECK_INTERVAL = 5
LOOKBACK_MINUTES = 10
ALERT_INACTIVE_MINUTES = 30
ROLLING_CONTEXT = pd.Timedelta(minutes=5)
EVENT_CATEGORIES = dict.fromkeys(AUTH_EVENT_TYPES, "Authentication") | {
    "firewall_block": "Firewall",
    "web_request": "Web",
}
AUTH_ANOMALY_TITLE = "Unusual Authentication Activity"
DAILY_AUTH_TITLES = {AUTH_ANOMALY_TITLE, "Possible Password Spray"}
SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3}
logger = logging.getLogger(__name__)


@dataclass
class PendingBatch:
    newest_event_id: int
    unsaved_alerts: deque

    def save(self):
        #don't retry saved alerts
        if self.unsaved_alerts:
            newest_observations = _active_observations()
            inactive_cutoff = pd.Timestamp.now(tz="UTC") - pd.Timedelta(minutes=ALERT_INACTIVE_MINUTES)
        while self.unsaved_alerts:
            alert = self.unsaved_alerts[0]
            observed_end = alert["observed_end"]
            key = _alert_key(alert)
            active_end = newest_observations.get(key)
            if observed_end < inactive_cutoff:
                # log old hits without opening alerts
                logger.info("Historical finding not opened as Active: %s (%s), observed %s to %s",
                            alert["title"], alert["ip_address"], alert["observed_start"], observed_end)
            elif active_end is not None and observed_end < active_end:
                logger.info("Kept newer evidence for %s (%s): %s is older than %s",
                            alert["title"], alert["ip_address"], observed_end, active_end)
            else:
                action = save_or_update_alert(alert)
                newest_observations[key] = observed_end
                logger.info("Incident %s: %s (%s)", action, alert["title"], alert["ip_address"])
            self.unsaved_alerts.popleft()
        save_last_event_id(self.newest_event_id)
        return self.newest_event_id


def _canonical_ip(value):
    if not isinstance(value, str):
        return None
    try:
        return str(ip_address(value.strip()))
    except ValueError:
        return None


def _scope_key(record):
    meta = normalize_source_metadata(record)
    source_type = meta["source_type"]
    source_id = meta["source_id"]
    host_id = meta["host_id"]
    hostname = meta["hostname"]
    source_id = str(source_id) if source_id is not None else None

    if source_type in ("elasticsearch", "wazuh") and source_id is None:
        return None

    #use host ID before hostname
    if host_id is not None:
        return source_type, source_id, "id", str(host_id)
    if hostname is not None:
        return source_type, source_id, "hostname", hostname.lower()

    #allow old local logs
    if source_type in (None, "local") and source_id is None:
        return source_type, source_id, "legacy", None
    return None


def _usable_logs(events):
    logs = normalize_events(events, trust_timestamp_utc=True)
    logs["timestamp"] = logs["timestamp_utc"]
    logs["ip_address"] = logs["ip_address"].map(_canonical_ip)
    event_types = logs["event_type"].map(lambda value: value.strip() if isinstance(value, str) else "")
    logs["event_type"] = event_types
    categories = event_types.map(EVENT_CATEGORIES)
    is_auth = categories.eq("Authentication")
    valid_auth = (
        logs["username"].astype("string").str.strip().fillna("").ne("")
        & logs["status"].astype("string").str.strip().str.lower().isin(("success", "failed"))
    )
    scopes = pd.Series(
        [_scope_key(row) for row in logs.to_dict("records")], index=logs.index, dtype=object,
    )
    usable = (
        logs["timestamp_utc"].notna()
        & logs["ip_address"].notna()
        & (~is_auth | valid_auth)
        & scopes.notna()
    )
    unsupported = categories.isna()
    rejected = ~unsupported & ~usable
    uncertain_auth = (is_auth & rejected) | event_types.eq("")
    return logs.loc[usable & ~unsupported].copy(), rejected, unsupported, uncertain_auth, scopes


def _observation_windows(timestamps, now):
    recent_start = now - pd.Timedelta(minutes=LOOKBACK_MINUTES)
    windows = []
    if timestamps.gt(recent_start).any():
        windows.append((recent_start - ROLLING_CONTEXT, now))
    delayed_slices = timestamps[timestamps.le(recent_start)].dt.floor(ROLLING_CONTEXT).unique()
    windows.extend((start - ROLLING_CONTEXT, min(start + 2 * ROLLING_CONTEXT, now)) for start in delayed_slices)
    return windows


def _alert_key(alert):
    return _scope_key(alert), alert["category"], alert["title"], alert["ip_address"]


def _active_observations():
    newest = {}
    for alert in get_security_alerts().to_dict("records"):
        if alert["status"] != "Active":
            continue
        end = pd.to_datetime(alert["observed_end"], utc=True, errors="coerce")
        if pd.notna(end):
            key = _alert_key(alert)
            newest[key] = max(end, newest.get(key, end))
    return newest


def _annotate_auth_scope(alert, start, end, uncertain_auth_count):
    if alert["title"] not in DAILY_AUTH_TITLES:
        return alert
    description = alert["description"] + " Partial UTC-day observation; only events in the analysis window were analyzed."
    evidence = {
        **alert["evidence"],
        "analysis_scope": "partial_utc_day",
        "analysis_window_start_exclusive": start.isoformat(),
        "analysis_window_end_inclusive": end.isoformat(),
    }
    if alert["title"] == AUTH_ANOMALY_TITLE:
        evidence["comparison_incomplete"] = bool(uncertain_auth_count)
        evidence["unusable_or_unclassifiable_comparison_records"] = uncertain_auth_count
        if uncertain_auth_count:
            description += (f" Provisional finding: {uncertain_auth_count} unusable or unclassifiable "
                            "record(s) could change the statistical comparison.")
    return {**alert, "description": description, "evidence": evidence}


def _directly_updated(alert, new_by_source):
    scope, category, title, source = _alert_key(alert)
    timestamps = new_by_source.get((scope, category, source))
    if timestamps is None:
        return False
    observed_start, observed_end = alert["observed_start"], alert["observed_end"]
    if title == "Possible Brute-Force Attack":
        return (timestamps.gt(observed_start - ROLLING_CONTEXT) & timestamps.le(observed_end)).any()
    return timestamps.between(observed_start, observed_end).any()


def _affected_alerts(logs, last_event_id, source_timezones):
    new_logs = logs.loc[logs["id"].gt(last_event_id)]
    if new_logs.empty:
        return []
    new_by_source = {}
    new_auth_sources = {}
    for scope, device_logs in device_partitions(new_logs):
        key = _scope_key(scope)
        categories = device_logs["event_type"].map(EVENT_CATEGORIES)
        for (category, source), group in device_logs.groupby([categories, "ip_address"]):
            new_by_source[(key, category, source)] = group["timestamp_utc"]
        new_auth_sources[key] = set(device_logs.loc[categories.eq("Authentication"), "ip_address"])

    alerts = generate_alerts(
        logs, source_timezones=source_timezones, trust_timestamp_utc=True,
    ).to_dict("records")
    affected = []
    peer_candidates = []
    for alert in alerts:
        if _directly_updated(alert, new_by_source):
            affected.append(alert)
        elif (alert["title"] == AUTH_ANOMALY_TITLE
              and new_auth_sources.get(_scope_key(alert), set()).difference({alert["ip_address"]})):
            peer_candidates.append(alert)

    if peer_candidates:
        baseline = generate_alerts(
            logs.loc[logs["id"].le(last_event_id)],
            source_timezones=source_timezones,
            trust_timestamp_utc=True,
        )

        def summary_key(alert):
            return (*_alert_key(alert), alert["evidence"].get("date"))

        previous_severity = {
            summary_key(alert): SEVERITY_ORDER[alert["severity"]]
            for alert in baseline.to_dict("records") if alert["title"] == AUTH_ANOMALY_TITLE
        }
        affected.extend(
            alert for alert in peer_candidates
            if SEVERITY_ORDER[alert["severity"]] > previous_severity.get(summary_key(alert), 0)
        )
    return affected


def _prepare_batch(new_events, last_event_id, source_timezones):
    newest_event_id = int(new_events["id"].max())
    now = pd.Timestamp.now(tz="UTC")
    new_logs, unusable, unsupported, uncertain_auth, new_scopes = _usable_logs(new_events)
    missing_time = new_events["timestamp_utc"].isna()
    missing_utc = int(missing_time.sum())
    #count undated auth only for its device
    unplaced_auth = uncertain_auth & missing_time
    future = new_logs["timestamp_utc"].gt(now)
    if missing_utc:
        logger.warning("Skipping %d event(s) without a normalized UTC timestamp through ID %d",
                       missing_utc, newest_event_id)
    if unusable.any():
        logger.warning("%d new supported event(s) are unusable "
                       "(invalid timestamp, source IP, auth fields or device identity)", unusable.sum())
    if unsupported.any():
        logger.warning("Ignoring %d event(s) with unsupported or unclassifiable event types through ID %d",
                       unsupported.sum(), newest_event_id)
    if future.any():
        logger.warning("Rejecting %d future-dated event(s) as incident triggers through ID %d; "
                       "the checkpoint will not replay them as new events. Check source clocks.",
                       future.sum(), newest_event_id)
    new_logs = new_logs.loc[~future]
    alerts_by_key = {}
    incomplete_context = False
    for scope, device_logs in device_partitions(new_logs):
        scope_key = _scope_key(scope)
        unplaced_auth_count = int((unplaced_auth & new_scopes.map(lambda key: key == scope_key)).sum())
        for start, end in _observation_windows(device_logs["timestamp_utc"], now):
            # load context for this window
            context = get_events_since(start, end)
            logs, rejected, _, uncertain_context_auth, context_scopes = _usable_logs(
                context.loc[context["id"].le(newest_event_id)]
            )
            same_device = context_scopes.map(lambda key: key == scope_key)
            logs = logs.loc[same_device.reindex(logs.index)]
            incomplete_context |= bool((same_device & (rejected | uncertain_context_auth)).any())
            uncertain_auth_count = unplaced_auth_count + int((same_device & uncertain_context_auth).sum())
            for alert in _affected_alerts(logs, last_event_id, source_timezones):
                key = _alert_key(alert)
                previous = alerts_by_key.get(key)
                if previous is None or alert["observed_end"] > previous["observed_end"]:
                    alerts_by_key[key] = _annotate_auth_scope(alert, start, end, uncertain_auth_count)

    if unusable.any() or missing_utc or future.any() or incomplete_context:
        logger.warning("Analysis through event ID %d used incomplete evidence; %d qualifying incident(s)",
                       newest_event_id, len(alerts_by_key))
    else:
        logger.info("Analyzed %d new supported event(s) through ID %d; %d qualifying incident(s)",
                    len(new_logs), newest_event_id, len(alerts_by_key))
    return PendingBatch(newest_event_id, deque(alerts_by_key.values()))


def run_analysis_worker(*, source_timezones: SourceTimezones | None = None):
    logger.info("Security analysis worker started")
    last_event_id = None
    pending = None
    try:
        while True:
            try:
                if last_event_id is None:
                    checkpoint = get_last_event_id()
                    last_event_id = 0 if checkpoint is None else checkpoint
                    if checkpoint is None:
                        logger.info("No checkpoint found; processing previously collected events")
                    else:
                        logger.info("Resuming after event ID %d", last_event_id)

                if pending is None:
                    new_events = get_security_events_after_id(last_event_id)
                    if not new_events.empty:
                        pending = _prepare_batch(new_events, last_event_id, source_timezones)
                if pending is not None:
                    last_event_id = pending.save()
                    pending = None

                inactive_count = mark_stale_alerts_inactive(ALERT_INACTIVE_MINUTES)
                if inactive_count:
                    logger.info("Marked %d stale incident(s) inactive", inactive_count)
            except Exception:
                logger.exception("Worker cycle failed; retrying from the last committed checkpoint")
            time.sleep(CHECK_INTERVAL)
    except KeyboardInterrupt:
        logger.info("Security analysis worker stopped")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    run_analysis_worker()
