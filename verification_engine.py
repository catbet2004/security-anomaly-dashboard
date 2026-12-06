import pandas as pd
from alert_engine import generate_alerts
from store_events import(get_events_since, save_incident_verification)

CATEGORY_EVENTS={
    "Authentication": [
        "ssh_login",
        "vpn_login",
        "windows_login",
    ],
    "Firewall": [
        "firewall_block", 
    ],
    "Web":[
        "web_request",
    ],
}

def verify_incident(incident:dict, minutes:int=10):
    alert_id=int(incident["id"])
    title=incident["title"]
    category=incident["category"]
    ip_address=incident.get("ip_address")

    result="Insufficient Evidence"
    details=""
    events_checked=0
    if minutes<=0:
        raise ValueError("Minutes must be positive.")

    checked_at=pd.Timestamp.now()
    start_time=checked_at - pd.Timedelta(minutes=minutes)


    if category not in CATEGORY_EVENTS:
        details=("Verification is not yet supported for this incident category.")

    elif pd.isna(ip_address) or not str(ip_address).strip():
        details=("This incident has no source IP to match against recorded activity.")

    else:
        recent_events=get_events_since(start_time, checked_at)

        if recent_events.empty:
            details=(
                "No security events were recorded in the observation window."
                "There is not enough evidence to assess the incident."
            )
        elif not{
            "event_type",
            "ip_address",
        }.issubset(recent_events.columns):
            details=("The security events are missing fields required for verification.")

        else:
            relevant_events=recent_events[
                (
                    recent_events["event_type"].isin(CATEGORY_EVENTS[category]
                    )
                )&
                (
                    recent_events["ip_address"].fillna("").astype(str)==str(ip_address)
                )
            ].copy()

            events_checked=len(relevant_events)

    
            if relevant_events.empty:
                details=(
                    "No related events were found for this IP and category."
                    " There is not enough evidence to verify this issue."
                )
            else:
                findings=generate_alerts(relevant_events)
          

                if findings.empty:
                    matching_findings=findings

                else:
        
                    matching_findings=findings[
                        (findings["title"]==title)&
                        (findings["category"]==category)&
                        (findings["ip_address"].fillna("").astype(str)==str(ip_address))
                    ]

                if not matching_findings.empty:
                    result="Still Detected"

                    details=(
                        f"The pattern for '{title}' was detected in the observation window."
                        " This may include the original incident's events."
                        " The suspicious activity may still require attention."
                    )
                else:
                    result="Not Detected"

                    details=(
                        f"The pattern for '{title}' was not detected in the checked activity."
                        " This does not confirm that the root security issue was fixed."
                    )
    details+=(f"Observation window {start_time} to {checked_at} ")

    save_incident_verification(alert_id=alert_id, result=result, details=details, events_checked=events_checked)

    return{
        "alert_id": alert_id,
        "incident": title,
        "ip_address": ip_address,
        "result": result,
        "details":details,
        "events_checked":events_checked,
        "window_start": str(start_time),

        "fix_attempted_at": None,
        "checked_at": str(checked_at),
    }