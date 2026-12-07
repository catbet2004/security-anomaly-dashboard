import json
from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import ip_address
from math import isfinite
from numbers import Integral, Real

import pandas as pd

from analyzer import (
    BRUTE_FORCE_FAILURE_THRESHOLD, BRUTE_FORCE_MAX_ACCOUNTS,
    MEDIUM_ANOMALY_THRESHOLD, PASSWORD_SPRAY_ACCOUNT_THRESHOLD,
    SCOPE_COLUMNS, device_scope_key,
)
from event_normalizer import normalize_event, normalize_source_metadata, parse_event_data
from firewall_analysis import PORT_SCAN_THRESHOLD, REPEATED_BLOCKS_THRESHOLD, SENSITIVE_PORTS
from store_events import json_safe_evidence
from web_threats import AUTH_PROBE_THRESHOLD, PATH_SCAN_THRESHOLD, REQUEST_RATE_THRESHOLD, SENSITIVE_PATH_THRESHOLD


@dataclass(frozen=True)
class Rule:
    category: str
    meaning: str
    threshold: str
    metrics: tuple[tuple[str, str], ...]
    false_positives: str
    investigation: str
    remediation: str
    activity_check: str
    control_check: str
    primary_impact: str
    coverage: tuple[tuple[str, str], ...] = ()


REMEDIATION_RULES = {
    "Possible Brute-Force Attack": Rule(
        "Authentication",
        "Repeated failures concentrated on a small set of accounts can indicate password guessing.",
        f"At least {BRUTE_FORCE_FAILURE_THRESHOLD} failures across at most {BRUTE_FORCE_MAX_ACCOUNTS} "
        "failed accounts in the same rolling five-minute window.",
        (("max_failed_5min", "peak five-minute failures"), ("unique_failed_users", "distinct failed accounts in the summary")),
        "A user typing the wrong password, stale saved credentials, or an automated retry loop.",
        "Check whether the failures stopped after a credential correction, whether a known service was retrying, "
        "and whether any later success or session was unexpected.",
        "If protections are missing, review MFA and login throttling. Escalate unexpected successful sessions "
        "to the account owner or incident response team before considering credential changes.",
        "Look for another concentrated five-minute burst and review whether it was followed by an unexpected successful sign-in.",
        "Confirm the affected login service enforces the intended MFA and retry controls; use an approved test account if needed.",
        "A successful guess could allow account takeover; repeated failures could lock out legitimate users.",
    ),
    "Possible Password Spray": Rule(
        "Authentication",
        "Failures spread across several accounts from one source are consistent with password spraying, but do not show that the same password was used.",
        f"At least {PASSWORD_SPRAY_ACCOUNT_THRESHOLD} distinct accounts with failures in a UTC-day summary of the supplied events.",
        (("unique_failed_users", "distinct failed accounts"), ("failed_attempts", "failed attempts")),
        "A shared VPN gateway, expired application credentials, or a misconfigured identity integration.",
        "Compare the affected accounts' failure reasons, clients, identity-provider records, and successful sessions; confirm whether the IP is shared.",
        "If the activity is unauthorized and controls are insufficient, review MFA and abuse protections across the affected accounts. "
        "Avoid blanket lockouts or resets based on failures alone.",
        "Compare distinct failed accounts and subsequent sign-ins over an appropriate UTC-day interval, not just a short lookback.",
        "Verify policy coverage for the affected accounts and that sanctioned clients can still sign in.",
        "Unauthorized access to multiple accounts is possible if a credential works; overly broad lockouts can also disrupt users.",
    ),
    "Unusual Authentication Activity": Rule(
        "Authentication",
        "This source's authentication metrics differed from comparison activity; a statistical outlier is not proof of malicious behavior.",
        f"Medium or High risk with a statistical anomaly score of at least {MEDIUM_ANOMALY_THRESHOLD:g}, "
        "excluding bonuses from deterministic rules.",
        (("statistical_anomaly_score", "statistical anomaly score"), ("off_hour_attempts", "off-hour attempts"),
         ("failed_attempts", "failed attempts")),
        "Shift work, a maintenance window, a migration, or changed proxy or VPN routing.",
        "Compare with a representative login baseline and change schedules. Validate unusual successful logins with users or service owners.",
        "Address any confirmed access-control gap or compromised session. If the change is legitimate, document the baseline shift before tuning alerts.",
        "Compare the source with representative peer activity; check whether the score was based on a partial UTC day or incomplete data.",
        "Independently inspect identity policies, session records, and access logs. An anomaly score is not a policy test.",
        "If the anomaly reflects account misuse, an unauthorized party could access data or make changes under that account.",
    ),
    "Possible Port Scan": Rule(
        "Firewall",
        "Blocks across many ports in a short period can indicate service discovery.",
        f"At least {PORT_SCAN_THRESHOLD} distinct destination ports in a rolling five-minute window.",
        (("max_unique_ports_5min", "peak five-minute distinct ports"), ("total_blocks", "total blocks")),
        "Authorized vulnerability scanning, penetration testing, or network inventory activity.",
        "Compare ports, source, scope, and timing with approved scans. Check whether any connections were allowed rather than relying on block logs alone.",
        "If a real exposure is confirmed, review segmentation and restrict unnecessary access with the service owner's approval.",
        "Check whether another burst reached the distinct-port threshold and correlate blocked and allowed traffic.",
        "Check the intended firewall policy and actual listener inventory from an approved network vantage point.",
        "Reconnaissance could reveal reachable services if other traffic was allowed; blocked traffic does not prove exposure.",
        (("blocks_with_port", "total_blocks"),),
    ),
    "Repeated Blocked Connections": Rule(
        "Firewall",
        "The firewall repeatedly denied connections. This can indicate persistent attempts or a control operating as intended.",
        f"At least {REPEATED_BLOCKS_THRESHOLD} blocks in a rolling five-minute window, regardless of port diversity.",
        (("max_blocks_5min", "peak five-minute blocks"), ("total_blocks", "total blocks")),
        "A misconfigured client retrying a prohibited destination, a monitoring check, or an approved policy test.",
        "Correlate the denies with rule IDs and client schedules, and check for related allowed traffic or resource pressure.",
        "If denies are expected and legitimate traffic works, leave the firewall policy in place. Coordinate correction of any misconfigured client.",
        "Check for continued blocks and changes in allowed traffic. Continued blocks may indicate that protection remains effective.",
        "Independently confirm the intended deny rule is active and allowed traffic still reaches its destination.",
        "Sustained unwanted traffic may consume resources, but deny records alone do not establish unauthorized access or disruption.",
    ),
    "Sensitive Service Targeted": Rule(
        "Firewall",
        "Blocked connections targeted a port associated with a sensitive service. The port number does not establish which service was listening, reachable, or vulnerable.",
        "At least one observed destination port is on the configured sensitive-port list.",
        (),
        "An authorized compliance check or a legitimate client using the wrong destination or port.",
        "Confirm the actual listener and whether any connection was allowed. Compare the attempt with authorized monitoring and service ownership records.",
        "If an unnecessary or unintended exposure is confirmed, have the owner review segmentation, access policy, and supported updates before making changes.",
        "Review later attempts to the same ports alongside allowed and denied outcomes.",
        "Verify which service is listening and confirm intended reachability from approved networks.",
        "An exposed sensitive service could permit unauthorized access or data disclosure if its access controls fail; exposure was not established by this alert.",
        (("blocks_with_port", "total_blocks"),),
    ),
    "Possible Web Authentication Probe": Rule(
        "Web",
        "A burst of HTTP 401/403 responses can indicate access probing. These codes are not proof of failed password attempts.",
        f"At least {AUTH_PROBE_THRESHOLD} HTTP 401/403 responses in a rolling five-minute window.",
        (("max_failed_5min", "peak five-minute 401/403 responses"), ("failed_auth_requests", "total 401/403 responses")),
        "Expired tokens, misconfigured permissions, an automated client retry loop, or authorized security testing.",
        "Check the response producer and correlate web request IDs with application or identity-provider audit logs before attributing the requests to an account.",
        "If abuse or a control gap is confirmed, review endpoint access policies and proportionate rate limiting; coordinate fixes for legitimate clients.",
        "Look for recurring 401/403 bursts and correlate them with login and authorization logs rather than treating them as password failures.",
        "Confirm the endpoint denies unauthorized access and authorized clients still work using approved test identities.",
        "A successful authorization bypass could expose protected resources or let an unauthorized party modify them; denial responses do not demonstrate a bypass.",
        (("requests_with_status", "total_requests"),),
    ),
    "Sensitive Web Paths Probed": Rule(
        "Web",
        "Requests matched sensitive URL path segments; a matching path does not establish that the resource exists or was accessible.",
        f"At least {SENSITIVE_PATH_THRESHOLD} distinct sensitive paths and {SENSITIVE_PATH_THRESHOLD} distinct sensitive patterns.",
        (),
        "An approved web security scan, an authorized crawler, or monitoring of administrative pages.",
        "Check the requested paths, actual response codes, and any served content in authorized logs. Compare timing and source with approved activity.",
        "If sensitive content is accessible unintentionally, coordinate changes to access controls or deployment configuration. If legitimate requests were correctly blocked, avoid unnecessary disruption.",
        "Check whether the same paths or patterns recur and compare their actual response outcomes.",
        "Verify independently that sensitive resources are unavailable to unauthorized users and accessible only where intended.",
        "An unintentionally accessible resource could disclose confidential configuration or permit unauthorized administrative changes.",
        (("requests_with_path", "total_requests"),),
    ),
    "Possible Web Path Scan": Rule(
        "Web",
        "Many distinct URL paths returned HTTP 404. This can indicate enumeration, but the responses alone do not show that any sensitive path was found.",
        f"At least {PATH_SCAN_THRESHOLD} distinct paths tied specifically to HTTP 404 responses.",
        (("unique_404_paths", "distinct paths returning 404"), ("not_found_requests", "total 404 responses")),
        "A crawler following stale links, a recent site migration, or an authorized scan.",
        "Compare paths with known routes, referrers, crawler inventories, and release timing. Correlate with successful responses separately.",
        "Correct stale routes or links if that's the cause. Where abuse is corroborated, review proportionate request controls without disrupting legitimate crawlers.",
        "Compare subsequent distinct 404 paths and inspect any unexpected successful responses separately.",
        "Confirm intended routes remain reachable and sensitive resources are not served to unauthorized clients.",
        "Enumeration could reveal reachable resources on other requests; large volumes of misses could also add application load.",
        (("requests_with_status", "total_requests"), ("requests_with_path", "total_requests")),
    ),
    "High Web Request Rate": Rule(
        "Web",
        "The source generated a high request volume. Rate alone does not show denial of service or malicious intent.",
        f"At least {REQUEST_RATE_THRESHOLD} requests in a rolling one-minute window.",
        (("max_requests_1min", "peak one-minute requests"), ("total_requests", "total requests")),
        "A legitimate traffic surge, authorized load testing or crawling, or many users behind one proxy or VPN.",
        "Compare request rates with expected traffic, client identity, latency, backend saturation, and error rates. Confirm any scheduled test.",
        "If traffic is abusive or service health is affected, review capacity and targeted rate controls with the service owner rather than blocking a shared address by default.",
        "Compare one-minute request peaks and service health against a representative baseline.",
        "Use an approved load or policy test to confirm the controls protect availability without rejecting ordinary traffic.",
        "If the service cannot handle the volume, users may see latency, errors, or an outage; none follows from rate alone.",
    ),
}


CATEGORY_IMPACTS = {
    "Authentication": {
        "confidentiality": "A compromised account could expose data it can read.",
        "integrity": "An unauthorized session could change data or settings the account can modify.",
        "availability": "Retries, account lockouts, or loss of a privileged account could interrupt access.",
    },
    "Firewall": {
        "confidentiality": "An unintentionally reachable service could disclose data if its own protections fail.",
        "integrity": "A reachable service could allow unauthorized changes if access controls are bypassed.",
        "availability": "Sustained traffic or misuse of an exposed service could disrupt operations.",
    },
    "Web": {
        "confidentiality": "Unintentionally accessible content or accounts could expose protected information.",
        "integrity": "Unauthorized application access could allow changes to content, data, or configuration.",
        "availability": "Heavy or costly requests could increase errors or latency if capacity is exhausted.",
    },
}


REMEDIATION_SCHEMA_VERSION = 1

MINIMUM_TRIGGER_METRICS = {
    "Possible Brute-Force Attack": ("max_failed_5min", BRUTE_FORCE_FAILURE_THRESHOLD),
    "Possible Password Spray": ("unique_failed_users", PASSWORD_SPRAY_ACCOUNT_THRESHOLD),
    "Unusual Authentication Activity": ("statistical_anomaly_score", MEDIUM_ANOMALY_THRESHOLD),
    "Possible Port Scan": ("max_unique_ports_5min", PORT_SCAN_THRESHOLD),
    "Repeated Blocked Connections": ("max_blocks_5min", REPEATED_BLOCKS_THRESHOLD),
    "Possible Web Authentication Probe": ("max_failed_5min", AUTH_PROBE_THRESHOLD),
    "Possible Web Path Scan": ("unique_404_paths", PATH_SCAN_THRESHOLD),
    "High Web Request Rate": ("max_requests_1min", REQUEST_RATE_THRESHOLD),
}
NUMERIC_METRIC_KINDS = dict.fromkeys((
    "total_attempts", "successful_attempts", "failed_attempts", "unique_users", "unique_failed_users",
    "off_hour_attempts", "max_failed_5min", "total_blocks", "blocks_with_port", "unique_ports",
    "max_blocks_5min", "max_unique_ports_5min", "total_requests", "requests_with_status", "requests_with_path",
    "failed_auth_requests", "not_found_requests", "unique_paths", "unique_404_paths", "max_requests_1min",
    "unusable_or_unclassifiable_comparison_records",
), "count") | {
    "statistical_anomaly_score": "score", "anomaly_score": "score", "failure_rate": "rate", "port_coverage": "ratio",
}
RULE_FLAGS = {
    "Possible Brute-Force Attack": "brute_force_potential",
    "Possible Password Spray": "password_spray_potential",
    "Possible Port Scan": "possible_port_scan",
    "Repeated Blocked Connections": "repeated_blocks",
    "Possible Web Authentication Probe": "possible_auth_probe",
    "Sensitive Web Paths Probed": "possible_path_probe",
    "Possible Web Path Scan": "possible_404_scan",
    "High Web Request Rate": "high_request_rate",
}


def _read_evidence(value):
    encoding = "structured"
    nonfinite = set()
    try:
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return {}, "missing", nonfinite
            value = parse_event_data(raw)
            if not value:
                empty_object = raw.startswith("{") and raw.endswith("}") and not raw[1:-1].strip()
                return {}, ("missing" if empty_object else "malformed"), nonfinite
            encoding = "legacy_json"
        if not isinstance(value, Mapping):
            return {}, ("missing" if json_safe_evidence(value) is None else "malformed"), nonfinite
        # Collect invalid numeric inputs before JSON normalization collapses them into null.
        for key in NUMERIC_METRIC_KINDS.keys() & value.keys():
            raw = value[key]
            if isinstance(raw, Real) and not isinstance(raw, Integral) and not isfinite(raw):
                nonfinite.add(key)
        evidence = json_safe_evidence(value)
        json.dumps(evidence, allow_nan=False)
        return evidence, (encoding if evidence else "missing"), nonfinite
    except (TypeError, ValueError, OverflowError, RecursionError):
        return {}, "malformed", nonfinite


def _text(value):
    return value.strip() if isinstance(value, str) and value.strip() else None


def _timestamp(value):
    timestamp = normalize_event({"timestamp": value})["timestamp_utc"]
    return None if pd.isna(timestamp) else timestamp


def _supplied(value):
    if isinstance(value, str):
        return bool(value.strip())
    return not pd.api.types.is_scalar(value) or not pd.isna(value)


def _number(value, *, kind="count"):
    if isinstance(value, bool) or not isinstance(value, Real) or value < 0:
        return None
    if not isinstance(value, Integral) and not isfinite(value):
        return None
    if kind == "count":
        return int(value) if value == int(value) else None
    if (kind == "rate" and value > 100) or (kind == "ratio" and value > 1):
        return None
    return value


def _items(value, validator):
    if value is None:
        return None, 0
    if not isinstance(value, list):
        return None, 1
    items = [item for entry in value if (item := validator(entry)) is not None]
    rejected = len(value) - len(items)
    return (items if items or not value else None), rejected


def _port(value):
    return value if type(value) is int and 1 <= value <= 65535 else None


def _display(values):
    if values is None:
        return "unavailable"
    if not values:
        return "none recorded"
    return ", ".join(str(value) for value in values[:8]) + (" (and more)" if len(values) > 8 else "")


def _trigger_conflicts(title, evidence, metric, lists, rejected_lists):
    conflicts = []
    flag = RULE_FLAGS.get(title)
    if flag and evidence.get(flag) is False:
        conflicts.append(f"The recorded {flag} flag is explicitly false.")
    if title in MINIMUM_TRIGGER_METRICS:
        key, threshold = MINIMUM_TRIGGER_METRICS[title]
        observed = metric(key)
        if observed is not None and observed < threshold:
            conflicts.append(f"Recorded {key} ({observed}) is below the rule threshold ({threshold:g}).")
    if title == "Unusual Authentication Activity" and evidence.get("risk_level") == "Low":
        conflicts.append("The recorded authentication risk is Low; this alert requires Medium or High risk.")
    if title == "Sensitive Service Targeted":
        ports = lists["sensitive_ports"]
        if ports is not None and "sensitive_ports" not in rejected_lists and not set(ports).intersection(SENSITIVE_PORTS):
            conflicts.append("The recorded sensitive-port list contains no configured sensitive port.")
    if title == "Sensitive Web Paths Probed":
        for field in ("sensitive_paths", "sensitive_path_patterns"):
            values = lists[field]
            if values is not None and field not in rejected_lists and len(set(values)) < SENSITIVE_PATH_THRESHOLD:
                conflicts.append(f"Recorded {field} contains fewer than {SENSITIVE_PATH_THRESHOLD} distinct entries.")
    return conflicts


def _metric_conflicts(category, metric):
    #check metric bounds within the same scope
    bounds = {
        "Authentication": (
            ("failed_attempts", "total_attempts"), ("successful_attempts", "total_attempts"),
            ("off_hour_attempts", "total_attempts"), ("unique_users", "total_attempts"),
            ("unique_failed_users", "unique_users"), ("unique_failed_users", "failed_attempts"),
            ("statistical_anomaly_score", "anomaly_score"),
            
        ),
        "Firewall": (
            ("max_blocks_5min", "total_blocks"),
            ("unique_ports", "blocks_with_port"), ("unique_ports", "total_blocks"),
            ("max_unique_ports_5min", "unique_ports"), ("max_unique_ports_5min", "max_blocks_5min"),
            ("max_unique_ports_5min", "blocks_with_port"), ("max_unique_ports_5min", "total_blocks"),
        ),
        "Web": (
            ("max_requests_1min", "total_requests"), ("failed_auth_requests", "requests_with_status"),
            ("failed_auth_requests", "total_requests"), ("not_found_requests", "requests_with_status"),
            ("not_found_requests", "total_requests"), ("max_failed_5min", "failed_auth_requests"),
            ("max_failed_5min", "total_requests"), ("unique_paths", "requests_with_path"),
            ("unique_paths", "total_requests"), ("unique_404_paths", "unique_paths"),
            ("unique_404_paths", "not_found_requests"), ("unique_404_paths", "requests_with_path"),
            ("unique_404_paths", "total_requests"),
        ),
    }
    conflicts = []
    for key, upper_key in bounds[category]:
        observed, upper = metric(key), metric(upper_key)
        if observed is not None and upper is not None and observed > upper:
            conflicts.append(f"Recorded {key} ({observed}) exceeds {upper_key} ({upper}).")
    if category == "Authentication":
        failed, successful, total = (metric(key) for key in ("failed_attempts", "successful_attempts", "total_attempts"))
        if None not in (failed, successful, total) and failed <= total and successful <= total and failed + successful != total:
            conflicts.append(f"Failed and successful attempts sum to {failed + successful}, not total_attempts ({total}).")
    elif category == "Web":
        denied, not_found, with_status = (metric(key) for key in ("failed_auth_requests", "not_found_requests", "requests_with_status"))
        if None not in (denied, not_found, with_status) and denied <= with_status and not_found <= with_status and denied + not_found > with_status:
            conflicts.append(f"401/403 and 404 counts sum to {denied + not_found}, exceeding requests_with_status ({with_status}).")
    return conflicts


def _interpret_evidence(incident, rule):
    evidence, encoding, nonfinite = _read_evidence(incident.get("evidence"))
    notes, conflicts = [], []
    invalid_timestamps = []
    invalid_metrics = set(nonfinite)
    rejected_lists = {}

    def observation(key):
        for value in (incident.get(key), evidence.get(key)):
            timestamp = _timestamp(value)
            if timestamp is not None:
                return timestamp
            if _supplied(value) and key not in invalid_timestamps:
                invalid_timestamps.append(key)
                notes.append(f"Invalid {key}: an observation timestamp must be valid and include a timezone.")
        return None

    def metric(key):
        raw = evidence.get(key)
        result = _number(raw, kind=NUMERIC_METRIC_KINDS[key])
        if result is None and _supplied(raw):
            invalid_metrics.add(key)
        return result

    start, end = observation("observed_start"), observation("observed_end")
    invalid_range = start is not None and end is not None and start > end
    if invalid_range:
        conflicts.append("Observation start is later than observation end after conversion to UTC.")
        start = end = None
    lists = {}
    for field, validator in {
        "affected_accounts": _text, "targeted_ports": _port, "peak_ports": _port,
        "sensitive_ports": _port, "sensitive_paths": _text, "sensitive_path_patterns": _text, "not_found_paths": _text,
    }.items():
        key = "targeted_ports_5min" if field == "peak_ports" else field
        lists[field], rejected = _items(evidence.get(key), validator)
        if rejected:
            rejected_lists[key] = rejected
            notes.append(f"Rejected {rejected} invalid value(s) from {key}.")

    partial_day = evidence.get("analysis_scope") == "partial_utc_day" or evidence.get("partial_day") is True
    provisional = evidence.get("comparison_incomplete") is True or evidence.get("provisional") is True
    incomplete = provisional or evidence.get("incomplete") is True or evidence.get("context_incomplete") is True
    if partial_day:
        notes.append("The score or counts describe a partial UTC day, not the full day's activity.")
    if provisional:
        notes.append("The finding is provisional: incomplete comparison evidence could change the interpretation.")
    elif incomplete:
        notes.append("The incident reports incomplete detection evidence.")
    if encoding in ("missing", "malformed"):
        notes.append(f"Structured evidence is {encoding}. Review the original logs; unavailable metrics are not zero.")
        incomplete = True
    if start is None or end is None:
        notes.append("The complete observation time range is unavailable.")
        incomplete = True

    metrics, coverage, trigger_detail = {}, [], []
    if rule:
        if not rule.metrics:
            required = ("sensitive_ports",) if rule.category == "Firewall" else ("sensitive_paths", "sensitive_path_patterns")
            incomplete |= any(lists[key] is None for key in required)
        metrics = {name: metric(key) for key, name in rule.metrics}
        required_coverage = dict(rule.coverage)
        coverage_fields = required_coverage | {
            key: total_key for key, total_key in (
                ("blocks_with_port", "total_blocks"), ("requests_with_status", "total_requests"),
                ("requests_with_path", "total_requests"),
            ) if key in evidence
        }
        for key, total_key in coverage_fields.items():
            known, total = metric(key), metric(total_key)
            coverage.append({"field": key, "known": known, "total": total})
            if known is not None and total is not None and known > total:
                conflicts.append(f"Coverage {key} ({known}) exceeds {total_key} ({total}).")
            elif key in required_coverage and (known is None or total is None or known < total):
                incomplete = True
        incomplete |= any(value is None for value in metrics.values())
        trigger_detail.extend(f"{name}: {value}" if value is not None else f"{name}: unavailable"
                              for name, value in metrics.items())
        if rule.category == "Authentication":
            total, failures, rate = metric("total_attempts"), metric("failed_attempts"), metric("failure_rate")
            if total is not None and failures is not None and failures <= total:
                trigger_detail.append(f"{failures} of {total} attempts failed" + (f" ({rate}%)" if rate is not None else ""))
        elif rule.category == "Firewall" and lists["sensitive_ports"] is not None:
            trigger_detail.append(f"sensitive ports: {_display(lists['sensitive_ports'])}")
        elif rule.category == "Web" and lists["sensitive_paths"] is not None:
            trigger_detail.append(f"sensitive paths: {_display(lists['sensitive_paths'])}; patterns: {_display(lists['sensitive_path_patterns'])}")
        conflicts.extend(_metric_conflicts(rule.category, metric))
        conflicts.extend(_trigger_conflicts(_text(incident.get("title")), evidence, metric, lists, rejected_lists))
        if not trigger_detail:
            trigger_detail.append("Recorded trigger metrics are unavailable; the alert title alone does not confirm the threshold was met.")

    #check optional analyzer metrics too, even when they are not used by this rule.
    for key in NUMERIC_METRIC_KINDS.keys() & evidence.keys():
        metric(key)
    if invalid_metrics:
        notes.append("Invalid numeric evidence: " + ", ".join(sorted(invalid_metrics)) + ".")
    if nonfinite:
        notes.append("Nonfinite metrics were returned as null: " + ", ".join(sorted(nonfinite)) + ".")
    if conflicts:
        notes.extend(conflicts)
        trigger_detail.append("The recorded evidence is inconsistent; check the underlying events before relying on this trigger explanation.")
    incomplete |= bool(conflicts or invalid_timestamps or invalid_metrics or rejected_lists)
    return {
        "evidence": evidence, "status": encoding,
        "observed_start": start.isoformat() if start is not None else None,
        "observed_end": end.isoformat() if end is not None else None,
        "partial_day": partial_day, "provisional": provisional, "incomplete": incomplete,
        "contradictory": bool(conflicts), "conflicts": conflicts, "invalid_timestamps": invalid_timestamps,
        "invalid_observation_range": invalid_range, "invalid_metrics": sorted(invalid_metrics),
        "nonfinite_metrics": sorted(nonfinite),
        "rejected_list_entries": rejected_lists, "metrics": metrics, "coverage": coverage,
        "notes": notes, "trigger_detail": trigger_detail, **lists,
    }


def _evidence_review(category, context, title):
    if category == "Authentication":
        return f"Affected accounts: {_display(context['affected_accounts'])}. Review sign-in and session records for those accounts when known."
    if category == "Firewall":
        ports = context["sensitive_ports"]
        services = None if ports is None else [f"{port} ({SENSITIVE_PORTS.get(port, 'service unconfirmed')})" for port in ports]
        return (f"Recorded destination ports: {_display(context['targeted_ports'])}; "
                f"peak-window ports: {_display(context['peak_ports'])}; possible sensitive services: {_display(services)}. "
                "Confirm any actual listener and review its firewall outcomes.")
    if category == "Web":
        statuses = {
            "Possible Web Authentication Probe": "Review HTTP 401/403 with the identity or authorization logs.",
            "Possible Web Path Scan": "Review HTTP 404 responses separately from successful responses.",
        }.get(title, "Check the actual HTTP response codes and outcomes in the access logs.")
        return (f"Recorded sensitive paths: {_display(context['sensitive_paths'])}; "
                f"paths returning HTTP 404: {_display(context['not_found_paths'])}. {statuses}")
    return "Review the original event records to identify the affected accounts, systems, or services."


def _incident_id(value):
    if isinstance(value, str):
        text = value.strip()
        value = int(text) if text.isascii() and text.isdecimal() and len(text) <= 19 else None
    if isinstance(value, Integral) and not isinstance(value, bool):
        value = int(value)
        if 0 < value <= 2**63 - 1:
            return value
    return None


def _remediation_classification(rule, context, confirmed):
    if confirmed is True:
        return "User Action Required", "An analyst has independently confirmed that corrective action is needed."
    if not rule:
        return "Review Only", "No validated incident-specific rule is available. Review the source records before proposing changes."
    if context["incomplete"]:
        return "Insufficient Evidence", "Evidence is incomplete, invalid, or inconsistent. Review the underlying records before deciding what action is needed."
    return "Investigation Required", "The recorded evidence supports investigating this alert, but does not establish a need for configuration changes."


def _device_context(incident, context):
    metadata = normalize_source_metadata(incident)
    scope = device_scope_key(incident)
    evidence = context["evidence"]
    evidence_has_identity = any(
        _supplied(evidence.get(field))
        for field in ("source_type", "source_id", "host_id", "hostname")
    )
    issue = None
    if scope is None:
        issue = "invalid_device_identity"
        label = "Unidentified monitored device"
        context["notes"].append("The incident has no usable device and source identity.")
    elif evidence_has_identity and device_scope_key(evidence) != scope:
        issue = "evidence_scope_mismatch"
        label = "Device attribution requires review"
        message = "Recorded evidence has a different or incomplete device scope compared with the incident."
        context["notes"].append(message)
        context["conflicts"].append(message)
        context["contradictory"] = True
    elif scope[2] == "legacy":
        label = "Legacy single-device stream (physical device unconfirmed)"
        context["notes"].append("Physical device identity is unconfirmed for this legacy incident.")
    else:
        label = f"{metadata['hostname'] or scope[3]} ({scope[2]}: {scope[3]})"
        if not evidence_has_identity:
            context["notes"].append(
                "The evidence payload does not separately record device identity; attribution relies on the stored incident."
            )
    if issue:
        context["incomplete"] = True
    return metadata, scope, label, issue


def assess_remediation(incident: Mapping, *, confirmed_remediation_required: bool = False) -> dict:
    title, category = _text(incident.get("title")), _text(incident.get("category"))
    source = _text(incident.get("ip_address"))
    try:
        source = str(ip_address(source)) if source else None
    except ValueError:
        source = None
    rule = REMEDIATION_RULES.get(title)
    reason = None if rule and rule.category == category else ("category_mismatch" if rule else "unsupported_incident")
    if reason:
        rule = None
    context = _interpret_evidence(incident, rule)
    metadata, scope, device_label, device_issue = _device_context(incident, context)
    incident_id = _incident_id(incident.get("id"))
    verification_reason = reason or (
        "invalid_incident_id" if incident_id is None else "invalid_ip" if source is None else device_issue
    )
    eligible = verification_reason is None
    if device_issue:
        remediation_status = "Insufficient Evidence"
        remediation_status_reason = "Confirm which monitored device the evidence belongs to before deciding on corrective action."
    else:
        remediation_status, remediation_status_reason = _remediation_classification(
            rule, context, confirmed_remediation_required,
        )
    explanation = rule.meaning if rule else "No validated incident-specific rule matches this title and category. Review the source records before drawing conclusions."
    explanation += f" Recorded source IP: {source or 'unavailable'}. This alert does not confirm compromise or observed damage."
    deployment = metadata["source_type"] or "unknown source"
    if metadata["source_id"] is not None:
        deployment += f" (source ID: {metadata['source_id']})"
    review_attribution = device_issue is not None or scope[2] == "legacy"
    device_check = (
        f"Confirm the monitored device and its source deployment ({deployment} recorded)."
        if review_attribution else f"Investigate the monitored device {device_label} in the {deployment} deployment."
    )
    if metadata["collector_host"]:
        device_check += f" Collector: {metadata['collector_host']} (records collector, not the monitored device)."
    device_check += " The source IP identifies the origin of the activity, not the monitored device."
    verification = {
        "eligible": eligible,
        "reason_code": verification_reason or "eligible",
        "workflow": "verify_incident" if eligible else None,
        "activity": (f"Use one-click verification for the stored incident to recheck the activity window. {rule.activity_check}"
                     if eligible else "One-click verification requires a supported title and category, a valid incident ID, "
                     "a valid source IP, and a usable device scope with no conflicting evidence. Review the activity manually."
                     + (f" {rule.activity_check}" if rule and not device_issue else "")),
        "configuration": (
            "Confirm the monitored device before checking its controls." if review_attribution else
            rule.control_check if rule else "Ask the control owner to verify the intended settings and test them independently."
        ),
        "limitation": ("Not Detected means the rule was not observed in the checked activity; it does not establish successful remediation. "
                       "A recent window can include the original activity. Verify applied security controls independently."),
    }
    if scope is not None and scope[2] == "legacy":
        verification["limitation"] += " The legacy stream does not establish physical device identity."
    verification["limitation"] += " Stored events alone do not confirm complete collector coverage."
    if rule and category == "Firewall":
        verification["limitation"] += " Continued blocked connections may show the firewall is protecting the service."
    shared_source_check = "Confirm whether the address belongs to a shared proxy, VPN, or NAT gateway; an IP alone does not identify a person."
    return json_safe_evidence({
        "schema_version": REMEDIATION_SCHEMA_VERSION,
        "incident_id": incident_id, "title": title, "category": category, "ip_address": source,
        **{field: metadata[field] for field in SCOPE_COLUMNS},
        "device_label": device_label, "device_issue": device_issue,
        "monitored_device": device_label,
        "device_identity_status": device_issue or ("legacy" if scope[2] == "legacy" else "identified"),
        "severity": _text(incident.get("severity")), "risk_score": _number(incident.get("risk_score"), kind="score"),
        "incident_status": _text(incident.get("status")),
        "remediation_status": remediation_status,
        "remediation_status_reason": remediation_status_reason,
        "supported": rule is not None, "reason_code": reason or "supported_incident",
        "observed_start": context["observed_start"], "observed_end": context["observed_end"],
        "explanation": explanation,
        "why_triggered": {
            "rule": rule.threshold if rule else None,
            "observed": (["Confirm device attribution before relying on the recorded trigger metrics."]
                         if device_issue else context["trigger_detail"]),
        },
        "evidence": context["evidence"],
        "evidence_assessment": {key: context[key] for key in (
            "status", "partial_day", "provisional", "incomplete", "contradictory", "conflicts",
            "invalid_timestamps", "invalid_observation_range", "invalid_metrics", "nonfinite_metrics", "rejected_list_entries",
            "notes", "metrics", "coverage", "affected_accounts", "targeted_ports", "peak_ports", "sensitive_ports", "sensitive_paths",
            "sensitive_path_patterns", "not_found_paths",
        )},
        "potential_impact": {
            **(CATEGORY_IMPACTS[category] if rule else dict.fromkeys(("confidentiality", "integrity", "availability"))),
            "scenario": rule.primary_impact if rule else "Impact cannot be assessed from an unsupported incident type.",
            "caveat": "These are potential consequences, not evidence of damage or a prediction of likelihood.",
        },
        "false_positive_assessment": {
            "possible_explanations": rule.false_positives if rule else "Expected operations, an authorized test, or incomplete records.",
            "how_to_distinguish": [rule.investigation if rule else "Check the activity against the approved scope and operational schedules.", shared_source_check],
        },
        "recommendations": {
            "investigation": [
                device_check,
                (_evidence_review(category if rule else None, context, title) if not device_issue else
                 "Review original records to establish which device the evidence belongs to."),
                rule.investigation if rule else "Confirm the incident category, original events, and relevant control owner.",
                shared_source_check,
            ],
            "potential_remediation": [
                "Do not make device-specific changes until attribution is confirmed." if review_attribution else
                rule.remediation if rule else "Confirm a control gap before proposing any change.",
                "Obtain authorization before disruptive changes; keep effective controls in place unless a change is justified.",
            ],
        },
        "automated_fix_available": False,
        "automation_reason": ("Logs alone cannot establish authorization, exposure, or operational impact. "
                              "This assessment does not execute commands, block IPs, disable services, change credentials or policies, or modify incident status."),
        "verification": verification,
    })
