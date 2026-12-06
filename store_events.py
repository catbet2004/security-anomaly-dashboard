import json
import math
import sqlite3
from collections.abc import Mapping
from datetime import date
from pathlib import Path

from dateutil.tz import tzlocal
import numpy as np
import pandas as pd

from event_normalizer import SourceTimezones, normalize_event, parse_event_data

DATABASE_PATH=(Path(__file__).resolve().parent / "security_events.db" )

def get_connection():
    connection=sqlite3.connect(
        DATABASE_PATH,
        timeout=10,
        check_same_thread=False,
    )

    connection.execute("PRAGMA journal_mode=WAL;")

    connection.execute("PRAGMA foreign_keys=ON;")

    return connection

def migrate_alert_table(connection):
    columns={
        row[1] 
        for row in connection.execute(
            """
            PRAGMA table_info(security_alerts)
            """
        ).fetchall()
    }

    if "first_seen" not in columns:
        connection.execute(
            """
            ALTER TABLE security_alerts
            ADD COLUMN first_seen TEXT
            """
        )
    if "last_seen" not in columns:
        connection.execute(
            """
            ALTER TABLE security_alerts
            ADD COLUMN last_seen TEXT
            """
        )
    if "occurrence_count" not in columns:
        if "occurence_count" in columns:
            connection.execute(
                """
                ALTER TABLE security_alerts
                RENAME COLUMN occurence_count
                TO occurrence_count
                """
            )
        else:
            connection.execute(
                """
                ALTER TABLE security_alerts
                ADD COLUMN occurrence_count 
                INTEGER NOT NULL DEFAULT 1
                """
            )

    if "status" not in columns:
        connection.execute(
            """ 
            ALTER TABLE security_alerts
            ADD COLUMN status TEXT 
            DEFAULT 'Active'
            """
        )
    if "resolved_at" not in columns:
        connection.execute(
            """
            ALTER TABLE security_alerts
            ADD COLUMN resolved_at TEXT
            """
        )

    if "inactive_at" not in columns:
        connection.execute(
            """
            ALTER TABLE security_alerts
            ADD COLUMN inactive_at TEXT
            """
        )
    for column in ("observed_start", "observed_end", "evidence"):
        if column not in columns:
            connection.execute(f"ALTER TABLE security_alerts ADD COLUMN {column} TEXT")
    connection.execute(
        """
        UPDATE security_alerts
        SET
            first_seen=
                COALESCE(first_seen, timestamp),

            last_seen=
                COALESCE(last_seen, timestamp),

            occurrence_count=
                COALESCE(occurrence_count, 1),

            status=
                COALESCE(status, 'Active')
        WHERE first_seen IS NULL OR last_seen IS NULL OR occurrence_count IS NULL OR status IS NULL
        """
    )
        

def _utc_text(timestamp):
    # Fixed width keeps SQLite text comparisons exact at subsecond boundaries.
    return timestamp.isoformat(timespec="nanoseconds") if pd.notna(timestamp) else None


def _as_utc(value):
    return normalize_event({"timestamp": value}, unlabelled_timezone=tzlocal())["timestamp_utc"]


def _event_times(event, source_timezones):
    local_zone=tzlocal()
    if source_timezones is None:
        # Both collectors write host-local timestamps; legacy rows may lack a source label.
        source_timezones={"local": local_zone, "remote_syslog": local_zone}
        unlabelled_timezone=local_zone
    else:
        unlabelled_timezone=None
    normalized=normalize_event(
        event, source_timezones=source_timezones, unlabelled_timezone=unlabelled_timezone,
    )
    return normalized.get("timestamp"), normalized["timestamp_utc"]


def _migrate_event_timestamps(connection):
    columns={row[1] for row in connection.execute("PRAGMA table_info(security_events)")}
    if "timestamp_utc" not in columns:
        connection.execute("ALTER TABLE security_events ADD COLUMN timestamp_utc TEXT")
        rows=connection.execute("SELECT id, timestamp, log_source FROM security_events")
        connection.executemany(
            "UPDATE security_events SET timestamp_utc=? WHERE id=?",
            ((_utc_text(_event_times({"timestamp": timestamp, "log_source": source}, None)[1]), event_id)
             for event_id, timestamp, source in rows),
        )
    connection.execute("CREATE INDEX IF NOT EXISTS idx_security_events_utc ON security_events(timestamp_utc)")


def initialize_database():
    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            """ 
            CREATE TABLE IF NOT EXISTS security_events(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                timestamp_utc TEXT,
                username TEXT,
                ip_address TEXT,
                status TEXT,
                event_type TEXT,
                source_ip TEXT,
                log_source TEXT,
                raw_message TEXT,
                event_data TEXT
            )
             """
        )

        _migrate_event_timestamps(connection)

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_security_events_timestamp
            ON security_events(timestamp)
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_security_events_datetime
            ON security_events(datetime(timestamp))
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_security_events_ip_type
            ON security_events(ip_address, event_type, timestamp)
            """
        )

        connection.execute(
            """ 
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                ip_address TEXT,
                description TEXT,
                risk_score REAL,
                first_seen TEXT,
                last_seen TEXT,
                observed_start TEXT,
                observed_end TEXT,
                evidence TEXT,
                inactive_at TEXT,
                resolved_at TEXT,
                occurrence_count INTEGER
                    NOT NULL DEFAULT 1,
                status TEXT
                    NOT NULL DEFAULT 'Active'
            )
            """
        )
        migrate_alert_table(connection)

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_security_lookup

            ON security_alerts(
                category,
                title,
                ip_address,
                status
            )
            """
        )

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS worker_state (
                worker_name TEXT PRIMARY KEY,
                last_event_id INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        tables={
            row[0] for row in connection.execute(
                """SELECT name 
                FROM sqlite_master 
                WHERE type='table'"""
            ).fetchall()
        }

        if("incident_verifications" in tables and "incident_verification" not in tables):
            connection.execute(
                """ALTER TABLE incident_verifications 
                RENAME TO incident_verification"""
            )

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS incident_verification(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                fix_attempted_at TEXT,
                checked_at TEXT NOT NULL,
                result TEXT NOT NULL,
                details TEXT,
                events_checked INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (alert_id)
                    REFERENCES security_alerts(id)
            )
            """
        )
        verification_columns={
            row[1] for row in connection.execute(
                "PRAGMA table_info(incident_verification)"
            ).fetchall()
        }
        if "fix_attempted_at" not in verification_columns:
            connection.execute(
                """
                ALTER TABLE incident_verification
                ADD COLUMN fix_attempted_at TEXT
                """
            )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS
                idx_incident_verification_alert

            ON incident_verification(
                alert_id,
                id
            )
            """
        )

def save_security_event(event:dict, *, source_timezones:SourceTimezones | None=None):
    initialize_database()
    timestamp, timestamp_utc=_event_times(event, source_timezones)
    if "timestamp" not in event and timestamp is None:
        timestamp=timestamp_utc=pd.Timestamp.now(tz="UTC")

    known_fields={
        "timestamp",
        "timestamp_utc",
        "event_data",
        "username",
        "ip_address",
        "status",
        "event_type",
        "source_ip",
        "log_source",
        "raw_message",
    }

    payload=event.get("event_data")
    extra_data=parse_event_data(payload)
    malformed_text=isinstance(payload, str) and not extra_data and "".join(payload.split()) not in ("", "{}")
    extra_data.update({key: value for key, value in event.items() if key not in known_fields})
    if malformed_text:
        # Keep malformed raw evidence without storing invalid JSON in the payload column.
        extra_data["_raw_event_data"]=payload
    event_json=json.dumps(json_safe_evidence(extra_data), allow_nan=False, default=str)

    with get_connection() as connection:

        connection.execute(
            """ 
            INSERT INTO security_events(
                timestamp,
                timestamp_utc,
                username,
                ip_address,
                status,
                event_type,
                source_ip,
                log_source,
                raw_message,
                event_data
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(timestamp),
                _utc_text(timestamp_utc),
                *(json_safe_evidence(event.get(field)) for field in (
                    "username", "ip_address", "status", "event_type", "source_ip", "log_source", "raw_message",
                )),
                event_json,
            ),
        )

def get_security_events():

    initialize_database()

    with get_connection() as connection:
        events=pd.read_sql_query(
            """
            SELECT *
            FROM security_events
            ORDER BY timestamp_utc DESC, id DESC
            """,
            connection,
            parse_dates={"timestamp_utc": {"format": "ISO8601", "utc": True}},
        )
    return events

def get_security_events_after_id(event_id: int):

    initialize_database()
    with get_connection() as connection:

        events=pd.read_sql_query(
            """
            SELECT *
            FROM security_events
            WHERE id > ?
            ORDER BY id ASC
            """,
            connection,
            params=(event_id,),
            parse_dates={"timestamp_utc": {"format": "ISO8601", "utc": True}},
        )
    return events


def _get_events_in_window(start, end, *, include_start):
    initialize_database()
    start_operator=">=" if include_start else ">"
    with get_connection() as connection:
        return pd.read_sql_query(
            f"""
            SELECT * FROM security_events
            WHERE timestamp_utc {start_operator} ? AND timestamp_utc <= ?
            ORDER BY timestamp_utc ASC, id ASC
            """,
            connection,
            params=(_utc_text(start), _utc_text(end)),
            parse_dates={"timestamp_utc": {"format": "ISO8601", "utc": True}},
        )


def get_recent_events(minutes: int=10):
    """Return events from the inclusive UTC lookback window, retaining raw timestamps."""
    duration=pd.Timedelta(minutes=minutes)
    if pd.isna(duration) or duration<pd.Timedelta(0):
        raise ValueError("Lookback minutes must be nonnegative.")
    end=pd.Timestamp.now(tz="UTC")
    return _get_events_in_window(end-duration, end, include_start=True)


def get_events_since(start_time, end_time=None):
    """Return events in (start, end]; treat naive bounds as host-local time."""
    start=_as_utc(start_time)
    end=pd.Timestamp.now(tz="UTC") if end_time is None else _as_utc(end_time)
    if pd.isna(start) or pd.isna(end) or start>end:
        raise ValueError("Invalid verification time range.")
    return _get_events_in_window(start, end, include_start=False)


def get_last_event_id(worker_name: str="analysis_worker"):
    initialize_database()
    with get_connection() as connection:
        row=connection.execute(
            """
            SELECT last_event_id
            FROM worker_state
            WHERE worker_name=?
            """,
            (
                worker_name,
            ),
        ).fetchone()
    if row is None:
        return None

    return int(row[0])

def save_last_event_id(event_id:int, worker_name:str="analysis_worker"):
    initialize_database()
    timestamp=_utc_text(pd.Timestamp.now(tz="UTC"))
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO worker_state (
                worker_name,
                last_event_id,
                updated_at
            )

            VALUES (?, ?, ?)

            ON CONFLICT(worker_name)
            DO UPDATE SET
                last_event_id=excluded.last_event_id,
                updated_at=excluded.updated_at
            """,
            (
                worker_name,
                event_id,
                str(timestamp),
            ),
        )

def json_safe_evidence(value):
    #keep missing and nonfinite metrics as JSON null without losing False or zero
    if isinstance(value, Mapping):
        return {key: json_safe_evidence(item) for key, item in value.items()}
    if isinstance(value, np.ndarray):
        return json_safe_evidence(value.tolist())
    if isinstance(value, (list, tuple)):
        return [json_safe_evidence(item) for item in value]
    if pd.api.types.is_scalar(value) and pd.isna(value):
        return None
    if isinstance(value, (float, np.floating)):
        value=float(value)
        return value if math.isfinite(value) else None
    if isinstance(value, np.datetime64):
        return pd.Timestamp(value).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, np.generic):
        return value.item()
    return value


def save_or_update_alert(alert:dict):
    initialize_database()

    detected_at=alert.get("detected_at")
    if pd.isna(detected_at):
        detected_at=alert.get("timestamp")
    timestamp=pd.Timestamp.now(tz="UTC") if pd.isna(detected_at) else _as_utc(detected_at)
    if pd.isna(timestamp):
        raise ValueError("Invalid alert detection timestamp.")
    timestamp_text=_utc_text(timestamp)

    severity=alert.get("severity", "Low")

    category=alert.get("category", "Unknown")

    title=alert.get("title", "Unknown Alert")

    ip_address=alert.get("ip_address")

    description=alert.get("description")

    risk_score=alert.get("risk_score", 0)
    evidence=json_safe_evidence(alert.get("evidence"))
    evidence_json=json.dumps(evidence, allow_nan=False) if evidence is not None else None
    observed_start=_utc_text(_as_utc(alert.get("observed_start")))
    observed_end=_utc_text(_as_utc(alert.get("observed_end")))

    with get_connection() as connection:
        # Serialize the lookup and update so two writers can't replace a newer snapshot.
        connection.execute("BEGIN IMMEDIATE")
        existing_alert=connection.execute(
            """
            SELECT id, first_seen, last_seen, timestamp
            FROM security_alerts
            WHERE category = ? AND title = ?
            AND COALESCE(ip_address, '') = COALESCE (?, '')
            AND status='Active'
            ORDER BY id DESC
            LIMIT 1
            """,
            (
                category, title, ip_address,
            ),
        ).fetchone()

        if existing_alert is not None:
            alert_id, first_seen, last_seen, latest_snapshot=existing_alert
            first=_as_utc(first_seen)
            last=_as_utc(last_seen)
            latest=_as_utc(latest_snapshot)
            first_text=_utc_text(min(first, timestamp)) if pd.notna(first) else timestamp_text
            newest=max((value for value in (latest, last) if pd.notna(value)), default=pd.NaT)
            if pd.isna(newest) or timestamp>newest:
                # Replace the complete snapshot, including fields that are now missing.
                connection.execute(
                    """
                    UPDATE security_alerts
                    SET timestamp=?, first_seen=?, last_seen=?, severity=?, description=?, risk_score=?,
                        observed_start=?, observed_end=?, evidence=?, occurrence_count=occurrence_count+1
                    WHERE id=?
                    """,
                    (timestamp_text, first_text, timestamp_text, severity, description, risk_score,
                     observed_start, observed_end, evidence_json, alert_id),
                )
            else:
                connection.execute(
                    """
                    UPDATE security_alerts SET first_seen=?, occurrence_count=occurrence_count+1
                    WHERE id=?
                    """,
                    (first_text, alert_id),
                )
            return "updated"

        connection.execute(
            """
            INSERT INTO security_alerts(
                timestamp,
                first_seen,
                last_seen,
                severity,
                category,
                title,
                ip_address,
                description,
                risk_score,
                observed_start,
                observed_end,
                evidence,
                occurrence_count,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp_text,
                timestamp_text,
                timestamp_text,
                severity,
                category,
                title,
                ip_address,
                description,
                risk_score,
                observed_start,
                observed_end,
                evidence_json,
                1,
                "Active",
            ),
        )
        return "inserted"

def save_security_alert(alert:dict):

    return save_or_update_alert(alert)

def _decode_evidence(value):
    if not isinstance(value, str):
        return None
    try:
        return json_safe_evidence(json.loads(value))
    except (ValueError, RecursionError):
        return None


def get_security_alerts():
    """Return newest alerts first with evidence decoded into Python values."""
    initialize_database()

    with get_connection() as connection:
        alerts=pd.read_sql_query(
            """
            SELECT * FROM security_alerts ORDER BY id DESC
            """,
            connection,
        )
    alerts["evidence"]=pd.Series((_decode_evidence(value) for value in alerts["evidence"]),
                                index=alerts.index, dtype=object)
    return alerts.sort_values("timestamp", key=lambda values: values.map(_as_utc),
                              ascending=False, kind="stable").reset_index(drop=True)

def mark_stale_alerts_inactive(minutes: int =15):
    initialize_database()
    current_time=pd.Timestamp.now(tz="UTC")
    cutoff_time=current_time-pd.Timedelta(minutes=minutes)
    # Older alerts stored host-local timestamps without an offset.
    local_cutoff=cutoff_time.to_pydatetime(warn=False).astimezone().replace(tzinfo=None)

    with get_connection() as connection:
        cursor=connection.execute(
            """
            UPDATE security_alerts SET status='Inactive', inactive_at=?
            WHERE status='Active'
            AND datetime(last_seen)<CASE
                WHEN substr(last_seen, -6, 1) IN ('+', '-') OR substr(last_seen, -1)='Z'
                THEN datetime(?)
                ELSE datetime(?)
            END
            """,
            (
                _utc_text(current_time),
                _utc_text(cutoff_time),
                str(local_cutoff),
            ),
        )
        inactive_count=cursor.rowcount
    return inactive_count



def resolve_stale_alerts(minutes:int=15):
    
    return mark_stale_alerts_inactive(minutes)

def save_incident_verification(alert_id:int, result:str, details:str, events_checked:int, fix_attempted_at=None):
    initialize_database()

    checked_at=_utc_text(pd.Timestamp.now(tz="UTC"))

    with get_connection() as connection:
        alert_exists=connection.execute(
            """
            SELECT 1
            FROM security_alerts
            WHERE id=?
            """,
            (int(alert_id),),
        ).fetchone()

        if alert_exists is None:
            raise ValueError(f"Incident {alert_id} does not exist.")

        connection.execute(
            """
            INSERT INTO incident_verification(
                alert_id,
                fix_attempted_at,
                checked_at,
                result,
                details,
                events_checked
            )
            VALUES (?,?,?,?,?,?)
            """,
            (
                int(alert_id),
                _utc_text(_as_utc(fix_attempted_at)),
                checked_at,
                result,
                details,
                int(events_checked),
            ),
        )

def get_incident_verifications(alert_id:int):
    initialize_database()

    with get_connection() as connection:
        history=pd.read_sql_query(
            """
            SELECT 
                fix_attempted_at,
                checked_at,
                result,
                details,
                events_checked
            FROM incident_verification
            WHERE alert_id=?
            ORDER BY id DESC
            """, connection, params=(int(alert_id),),
        )
    return history

def update_incident_status(alert_id:int, new_status:str):
    initialize_database()

    allowed_statuses={
        "Active",
        "Inactive",
        "Resolved",
    }

    if new_status not in allowed_statuses:
        raise ValueError(f"Invalid incident status: {new_status}")

    current_time=_utc_text(pd.Timestamp.now(tz="UTC"))

    with get_connection() as connection:

        cursor=connection.execute(
            """
            UPDATE security_alerts
            SET 
                status=?,
                resolved_at=CASE
                    WHEN ? ='Resolved'
                    THEN COALESCE (resolved_at, ?)
                    ELSE NULL
                END,

                inactive_at=CASE
                    WHEN ? ='Inactive'
                    THEN COALESCE (inactive_at, ?)
                    ELSE NULL
                END
            WHERE id=?
            """,
            (
                new_status,
                new_status,
                current_time,
                new_status,
                current_time,
                int(alert_id),
            ),
        )

        return cursor.rowcount




