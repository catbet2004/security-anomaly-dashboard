from collections.abc import Mapping
from numbers import Integral

import pandas as pd

from analyzer import SCOPE_COLUMNS, device_scope_key
from event_normalizer import normalize_event, normalize_source_metadata
from remediation_engine import assess_remediation
from store_events import json_safe_evidence


RISK_SCHEMA_VERSION = 1
UNKNOWN = "Unknown"
LIKELIHOOD_LEVELS = ("Low", "Medium", "High")
IMPACT_LEVELS = ("Low", "Medium", "High", "Critical")
RISK_LEVELS = IMPACT_LEVELS
DEFAULT_RISK_MATRIX = {
    "Low": {"Low": "Low", "Medium": "Low", "High": "Medium", "Critical": "High"},
    "Medium": {"Low": "Low", "Medium": "Medium", "High": "High", "Critical": "High"},
    "High": {"Low": "Medium", "Medium": "High", "High": "High", "Critical": "Critical"},
}

LIKELIHOOD_CRITERIA = {
    "Possible Brute-Force Attack": ("pattern", "A concentrated failure burst is consistent with password guessing."),
    "Possible Password Spray": ("pattern", "Failures spanning distinct accounts support a spray hypothesis, not proof of a shared password."),
    "Unusual Authentication Activity": ("ambiguous", "A statistical login outlier can reflect a legitimate baseline change."),
    "Possible Port Scan": ("pattern", "Many distinct blocked ports in a short window are consistent with service discovery."),
    "Repeated Blocked Connections": ("ambiguous", "Repeated denies can result from retries or a firewall working as intended."),
    "Sensitive Service Targeted": ("ambiguous", "A sensitive destination port alone does not establish hostile intent or a reachable service."),
    "Possible Web Authentication Probe": ("pattern", "A denial burst can indicate probing; 401/403 responses do not prove password failures."),
    "Sensitive Web Paths Probed": ("pattern", "Multiple sensitive paths and patterns are consistent with targeted probing."),
    "Possible Web Path Scan": ("pattern", "Distinct missing paths can reflect enumeration, crawling, or stale links."),
    "High Web Request Rate": ("ambiguous", "Request volume alone cannot distinguish abuse from legitimate load."),
}

CORROBORATION_FACTORS = {
    "independent_suspicious_activity": "suspicious activity from an independent source",
    "unauthorized_access_confirmed": "related unauthorized access",
    "data_exposure_confirmed": "related unauthorized data exposure",
    "service_disruption_confirmed": "related service disruption",
    "authorized_activity_confirmed": "a match to an authorized operation",
}
HARM_FACTORS = ("unauthorized_access_confirmed", "data_exposure_confirmed", "service_disruption_confirmed")


def _mapping(value):
    return value if isinstance(value, Mapping) else {}


def _choice(value, options):
    if isinstance(value, str):
        return next((item for item in options if item.casefold() == value.strip().casefold()), None)
    return None


def _text(value):
    return value.strip() if isinstance(value, str) and value.strip() else None


def _scope_key(record):
    record = _mapping(record)
    #do not treat an unknown source type as legacy
    raw = record.get("source_type")
    if raw is not None and not (pd.api.types.is_scalar(raw) and pd.isna(raw)):
        if not (isinstance(raw, str) and not raw.strip()):
            if normalize_source_metadata({"source_type": raw})["source_type"] is None:
                return None
    return device_scope_key(record)


def _scope_status(incident, value):
    target = _scope_key(incident)
    if target is None:
        return "invalid_incident_scope"
    if target[2] == "legacy":
        return "legacy_unconfirmed"
    #reject conflicting sources even when the supplied host is missing
    meta = normalize_source_metadata(_mapping(value))
    if meta["source_type"] is not None and meta["source_type"] != target[0]:
        return "scope_mismatch"
    if meta["source_id"] is not None and str(meta["source_id"]) != target[1]:
        return "scope_mismatch"
    # Reject conflicting host identities even with incomplete deployment metadata.
    if target[2] == "id" and meta["host_id"] is not None:
        if str(meta["host_id"]) != target[3]:
            return "scope_mismatch"
    if target[2] == "hostname" and meta["host_id"] is None and meta["hostname"] is not None:
        if meta["hostname"].lower() != target[3]:
            return "scope_mismatch"
    supplied = _scope_key(value)
    if supplied is None:
        return "invalid_context_scope"
    if supplied[2] == "legacy":
        return "unscoped"
    return "matched" if supplied == target else "scope_mismatch"


def _incident_reference(value):
    if isinstance(value, str):
        value = value.strip()
        value = int(value) if value.isascii() and value.isdecimal() and len(value) <= 19 else None
    if isinstance(value, Integral) and not isinstance(value, bool):
        value = int(value)
        if 0 < value <= 2**63 - 1:
            return value
    return None


def _validated_asset_context(value, incident=None):
    asset = _mapping(value)
    criticality = _choice(asset.get("criticality"), IMPACT_LEVELS)
    exposure = _choice(asset.get("exposure"), ("Restricted", "Internal", "Public"))
    scope_status = _scope_status(incident, asset) if asset else "not_provided"
    metadata = normalize_source_metadata(asset)
    return {
        "criticality": criticality if scope_status == "matched" else None,
        "exposure": exposure if scope_status == "matched" else None,
        "reported_criticality": criticality,
        "reported_exposure": exposure,
        "scope_status": scope_status,
        **{field: metadata[field] for field in SCOPE_COLUMNS},
    }


def _incident_link_status(target_id, supplied_id):
    if target_id is None:
        return "invalid_incident_id"
    if supplied_id is None:
        return "unlinked"
    return "matched" if supplied_id == target_id else "incident_mismatch"


def _corroboration(context, incident):
    entries = {}
    context = _mapping(context)
    target_id = _incident_reference(_mapping(incident).get("id"))
    for key in CORROBORATION_FACTORS:
        raw = context.get(key)
        data = _mapping(raw)
        status = "Reported" if raw is True else _choice(data.get("status"), ("Reported", "Verified"))
        if status is None:
            continue
        reference = data.get("evidence_id")
        evidence_id = int(reference) if isinstance(reference, Integral) and not isinstance(reference, bool) and reference > 0 else _text(reference)
        timestamp = normalize_event({"timestamp": data.get("observed_at", data.get("timestamp"))})["timestamp_utc"]
        provenance = {
            "evidence_id": evidence_id,
            "recording_source": _text(data.get("recording_source")),
            "observed_at": timestamp.isoformat() if pd.notna(timestamp) else None,
            "analyst": _text(data.get("analyst")),
        }
        missing = [field for field, value in provenance.items() if value is None]
        scope_status = _scope_status(incident, data)
        incident_id = _incident_reference(data.get("incident_id"))
        incident_link_status = _incident_link_status(target_id, incident_id)
        metadata = normalize_source_metadata(data)
        verified = status == "Verified" and not missing and scope_status == incident_link_status == "matched"
        entries[key] = {
            "status": "verified" if verified else "reported",
            "reported_status": status.lower(),
            **provenance,
            "missing_provenance": missing,
            "incident_id": incident_id,
            "incident_link_status": incident_link_status,
            "scope_status": scope_status,
            **{field: metadata[field] for field in SCOPE_COLUMNS},
        }
    return entries


def _verified_flags(entries):
    return {key: entries.get(key, {}).get("status") == "verified" for key in CORROBORATION_FACTORS}


def _corroboration_factors(entries):
    factors = []
    for key, entry in entries.items():
        detail = CORROBORATION_FACTORS[key]
        if entry["status"] == "verified":
            factors.append(f"Analyst-verified record for {detail} matches the device and incident.")
        else:
            factors.append(
                f"Reported only: {detail} (device scope: {entry['scope_status']}; "
                f"incident link: {entry['incident_link_status']}). Do not treat this as verified corroboration."
            )
    return factors


def _confirmed_security_impact(flags):
    return flags["unauthorized_access_confirmed"] or flags["data_exposure_confirmed"]


def _conflicting_context(flags):
    return flags["authorized_activity_confirmed"] and (
        flags["independent_suspicious_activity"] or _confirmed_security_impact(flags)
    )


def _finding(level, *factors):
    return {"level": level, "factors": list(factors)}


def assess_confidence(incident, assessment):
    quality = assessment["evidence_assessment"]
    if not assessment["supported"]:
        return _finding(UNKNOWN, "No supported title and category pair matches the stored incident.")
    scope = _scope_key(incident)
    if assessment.get("device_issue") or scope is None:
        return _finding("Low", "Device attribution is incomplete or conflicting.", *quality["notes"])
    if quality["contradictory"]:
        return _finding("Low", "Stored evidence is contradictory.", *quality["conflicts"])
    if quality["status"] in {"missing", "malformed"}:
        return _finding("Low", f"Structured detection evidence is {quality['status']}.")
    if quality["incomplete"] or quality["provisional"]:
        return _finding("Low", "Required evidence is incomplete, invalid, or provisional.", *quality["notes"])
    if quality["partial_day"]:
        return _finding("Medium", "The comparison covers part of a UTC day, not a full-day baseline.")
    if scope[2] == "legacy":
        return _finding("Medium", "The legacy stream does not establish physical device identity.")
    return _finding("High", "No evidence-quality problems were flagged in the stored summary. This does not confirm malicious intent.")


def assess_likelihood(incident, assessment, context=None):
    entries = _corroboration(context, incident)
    verified = _verified_flags(entries)
    supplied_factors = _corroboration_factors(entries)
    if assessment.get("device_issue") or _scope_key(incident) is None:
        return _finding(UNKNOWN, "Resolve the incident's device attribution before rating likelihood.", *supplied_factors)
    if _conflicting_context(verified):
        return _finding(UNKNOWN, "The attributed records disagree on authorization; reconcile them before rating intent.", *supplied_factors)
    if _confirmed_security_impact(verified):
        return _finding("High", "The analyst-verified records support a related unauthorized security outcome; the stored alert alone does not.", *supplied_factors)
    if not assessment["supported"] or assessment["title"] not in LIKELIHOOD_CRITERIA:
        return _finding(UNKNOWN, "No validated likelihood criteria apply to this stored alert.", *supplied_factors)
    if verified["authorized_activity_confirmed"]:
        return _finding("Low", "An analyst-verified record matches the activity to an authorized operation.", *supplied_factors)

    kind, rationale = LIKELIHOOD_CRITERIA[assessment["title"]]
    confidence = assess_confidence(incident, assessment)["level"]
    if verified["independent_suspicious_activity"]:
        if confidence == "Low":
            return _finding("Medium", rationale, "Independent corroboration raises concern, but the stored detection evidence is limited.", *supplied_factors)
        return _finding("High", rationale, "The detection and an independent source support the same suspicious-activity hypothesis.", *supplied_factors)
    if confidence == "Low":
        return _finding(UNKNOWN, rationale, "Incomplete or contradictory evidence cannot support a likelihood rating by itself.", *supplied_factors)
    if kind == "ambiguous":
        return _finding(UNKNOWN, rationale, "Independent context is needed to distinguish normal operations from abuse.", *supplied_factors)
    return _finding("Medium", rationale, "The recorded pattern supports investigation, but there is no independent confirmation of intent or compromise.", *supplied_factors)


def assess_impact(incident, assessment, assess_context=None, *, context=None):
    asset = _validated_asset_context(assess_context, incident)
    criticality, exposure = asset["criticality"], asset["exposure"]
    entries = _corroboration(context, incident)
    verified = _verified_flags(entries)
    factors = [assessment["potential_impact"]["scenario"]]
    factors.append(f"Reported asset criticality: {criticality}." if criticality else "Asset criticality is unknown.")
    factors.append(f"Reported asset exposure: {exposure}. Exposure alone does not establish reachability of a specific service or a vulnerability."
                   if exposure else "Asset exposure is unknown.")
    if asset["scope_status"] not in ("matched", "not_provided"):
        factors.append(f"Asset context excluded: {asset['scope_status']}.")
    factors.extend(_corroboration_factors({key: entries[key] for key in HARM_FACTORS if key in entries}))
    if assessment.get("device_issue") or _scope_key(incident) is None:
        return _finding(UNKNOWN, *factors, "Resolve the incident's device attribution before rating impact.")
    if _confirmed_security_impact(verified):
        return _finding("Critical" if criticality == "Critical" else "High", *factors,
                        "The analyst-verified outcome warrants investigation; its full scope is not established here.")
    if verified["service_disruption_confirmed"]:
        level = criticality if criticality in ("High", "Critical") else "Medium"
        return _finding(level, *factors, "The disruption has an analyst-verified record, but its cause, duration, and business loss are not established here.")
    if not assessment["supported"] or criticality is None:
        return _finding(UNKNOWN, *factors, "A supported scenario and an asset criticality rating, or a corroborated outcome, are needed to rate impact.")
    return _finding(criticality, *factors, "Conditional rating based on asset criticality if the scenario materializes; no damage is inferred.")


def _validate_matrix(matrix, *, allow_non_monotonic=False):
    if not isinstance(matrix, Mapping) or set(matrix) != set(LIKELIHOOD_LEVELS):
        raise ValueError("Risk matrix must define Low, Medium and High likelihood rows.")
    for row in matrix.values():
        if not isinstance(row, Mapping) or set(row) != set(IMPACT_LEVELS):
            raise ValueError("Each risk matrix row must define Low, Medium, High and Critical impact.")
        if any(not isinstance(level, str) or level not in RISK_LEVELS for level in row.values()):
            raise ValueError("Risk matrix values must be Low, Medium, High or Critical.")
    if allow_non_monotonic is not True:
        ranks = {level: index for index, level in enumerate(RISK_LEVELS)}
        for i, likelihood in enumerate(LIKELIHOOD_LEVELS):
            for j, impact in enumerate(IMPACT_LEVELS):
                current = ranks[matrix[likelihood][impact]]
                if i and current < ranks[matrix[LIKELIHOOD_LEVELS[i - 1]][impact]]:
                    raise ValueError(f"Risk decreases as likelihood increases at {likelihood}/{impact}.")
                if j and current < ranks[matrix[likelihood][IMPACT_LEVELS[j - 1]]]:
                    raise ValueError(f"Risk decreases as impact increases at {likelihood}/{impact}.")
    return matrix


def calculate_risk(likelihood, impact, *, risk_matrix=None, allow_non_monotonic_matrix=False):
    matrix = DEFAULT_RISK_MATRIX if risk_matrix is None else _validate_matrix(
        risk_matrix, allow_non_monotonic=allow_non_monotonic_matrix,
    )
    likelihood = _choice(likelihood, LIKELIHOOD_LEVELS)
    impact = _choice(impact, IMPACT_LEVELS)
    return matrix[likelihood][impact] if likelihood and impact else UNKNOWN


def determine_priority(incident, likelihood, impact, confidence, *, risk=None, context=None):
    risk = calculate_risk(likelihood, impact) if risk is None else risk
    entries = _corroboration(context, incident)
    verified = _verified_flags(entries)
    if any(verified[key] for key in HARM_FACTORS):
        assessment = assess_remediation(incident)
        if assessment.get("device_issue") or _scope_key(incident) is None:
            return _finding(
                "Urgent Evidence Validation",
                "Resolve conflicting or incomplete device attribution before relying on the reported outcome.",
            )
        return _finding(
            "Urgent",
            "Investigate the analyst-verified security outcome or disruption "
            "promptly, regardless of the incident's lifecycle status.",
        )
    # Unrelated device or incident evidence must not escalate priority.
    if any(
        key in entries
        and entries[key]["scope_status"] != "scope_mismatch"
        and entries[key]["incident_link_status"] != "incident_mismatch"
        for key in HARM_FACTORS
    ):
        return _finding("Urgent Evidence Validation", "Promptly validate the reported harm or disruption. The report is not verified, even if the incident is marked resolved.")

    severity = _choice(incident.get("severity"), ("Low", "Medium", "High", "Critical"))
    lifecycle = _choice(incident.get("status"), ("Active", "Inactive", "Resolved"))
    historical = lifecycle in ("Inactive", "Resolved")
    urgency_factors = []
    if risk in ("High", "Critical"):
        urgency_factors.append(f"The qualitative risk rating is {risk}.")
    if impact == "Critical":
        urgency_factors.append("The potential impact is Critical even if likelihood is unknown.")
    if likelihood == "High":
        urgency_factors.append("The qualitative likelihood is High.")
    if severity in ("High", "Critical") and not historical:
        status_note = "Active" if lifecycle == "Active" else "of unknown lifecycle status"
        urgency_factors.append(f"This {severity}-severity detection is {status_note}; the stored severity is a triage signal, not proof of harm.")

    validation_factors = []
    if _conflicting_context(verified):
        validation_factors.append("Reconcile the conflicting authorization and suspicious-activity records.")
    if confidence not in ("Medium", "High"):
        validation_factors.append("Collect original records and corroboration; evidence quality does not support a firm finding.")
    if validation_factors:
        return _finding("Urgent Evidence Validation" if urgency_factors else "Validate Evidence", *urgency_factors, *validation_factors)
    if risk == "Critical":
        return _finding("Urgent", *urgency_factors, "Investigate promptly and verify the scope before taking corrective action.")
    if urgency_factors:
        return _finding("High Priority", *urgency_factors)
    if verified["authorized_activity_confirmed"]:
        return _finding("Routine Review", "Document the analyst-verified authorization and check that the activity stayed within scope.")
    if historical and severity not in ("High", "Critical"):
        return _finding("Routine Review", f"This incident is {lifecycle} and has no elevated risk or evidence of ongoing harm. Reassess if new activity is corroborated.")
    if historical:
        return _finding("Investigate", f"Review this {severity}-severity {lifecycle} incident; its status alone does not confirm successful remediation.")
    return _finding("Investigate", "Identify the source and affected assets, check controls, and gather independent evidence before recommending changes.")


def assess_risk(incident, *, asset_context=None, context=None, risk_matrix=None, allow_non_monotonic_matrix=False):
    assessment = assess_remediation(incident)
    asset = _validated_asset_context(asset_context, incident)
    confidence = assess_confidence(incident, assessment)
    likelihood = assess_likelihood(incident, assessment, context)
    impact = assess_impact(incident, assessment, asset_context, context=context)
    risk = calculate_risk(likelihood["level"], impact["level"], risk_matrix=risk_matrix,
                          allow_non_monotonic_matrix=allow_non_monotonic_matrix)
    priority = determine_priority(incident, likelihood["level"], impact["level"], confidence["level"], risk=risk, context=context)
    matrix_source = "default" if risk_matrix is None else "custom"
    matrix_reason = (f"{matrix_source.capitalize()} matrix: {likelihood['level']} likelihood × {impact['level']} impact = {risk}."
                     if risk != UNKNOWN else "The matrix cannot rate risk without both a likelihood and an impact rating.")
    return json_safe_evidence({
        "schema_version": RISK_SCHEMA_VERSION,
        "incident_id": assessment["incident_id"],
        "title": assessment["title"],
        "category": assessment["category"],
        "ip_address": assessment["ip_address"],
        **{field: assessment.get(field) for field in SCOPE_COLUMNS},
        "monitored_device": assessment.get("monitored_device"),
        "device_identity_status": (
            "invalid_device_identity" if _scope_key(incident) is None
            else assessment.get("device_identity_status")
        ),
        "supported": assessment["supported"], "incident_status": assessment["incident_status"],
        "severity": assessment["severity"], "detection_score": assessment["risk_score"],
        "asset_context": asset, "corroboration": _corroboration(context, incident),
        "false_positive_assessment": assessment["false_positive_assessment"],
        "likelihood": likelihood["level"], "likelihood_reason": " ".join(likelihood["factors"]),
        "impact": impact["level"], "impact_reason": " ".join(impact["factors"]),
        "evidence_support": confidence["level"], "confidence_reason": " ".join(confidence["factors"]),
        "risk_level": risk, "risk_reason": matrix_reason, "matrix_source": matrix_source,
        "non_monotonic_matrix_allowed": risk_matrix is not None and allow_non_monotonic_matrix is True,
        "priority": priority["level"], "priority_reason": " ".join(priority["factors"]),
        "remediation_status": assessment["remediation_status"],
        "evidence_assessment": assessment["evidence_assessment"],
        "factors": {"likelihood": likelihood["factors"], "impact": impact["factors"],
                    "confidence": confidence["factors"], "risk": [matrix_reason], "priority": priority["factors"]},
        "limitations": (
            "Qualitative analyst triage, not an attack probability, "
            "proof of compromise, or a measured business loss. "
            "Device-scoped asset ratings and corroboration are caller-supplied; "
            "matching attribution and provenance do not independently prove the underlying claims."
        ),
    })
