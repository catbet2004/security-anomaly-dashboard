import json
import math
import sqlite3
from collections.abc import Mapping
from datetime import date
from numbers import Integral
from pathlib import Path
from dateutil.tz import tzlocal
import numpy as np
import pandas as pd
from event_normalizer import NORMALIZED_METADATA_FIELDS, SourceTimezones, normalize_event, normalize_source_metadata, parse_event_data

DATABASE_PATH=(Path(__file__).resolve().parent / "security_events.db" )
_EVENT_METADATA_COLUMNS=tuple(field for field in NORMALIZED_METADATA_FIELDS if field!="raw_message")
_EVENT_IDENTITY_COLUMNS={"host_id", "source_id", "external_event_id"}
_ALERT_METADATA_COLUMNS=("host_id", "hostname", "source_id", "source_type", "collector_host")
_LEGACY_EVENT_COLUMNS=("username", "ip_address", "status", "event_type", "source_ip", "log_source", "raw_message")
_EVENT_DATE_COLUMNS={field: {"format": "ISO8601", "utc": True} for field in ("timestamp_utc", "ingested_at")}


def _identity_text(value):
    if isinstance(value, str) and value.strip():
        return value
    if isinstance(value, Integral) and not isinstance(value, (bool, np.bool_)):
        return str(int(value))
    return None


def _add_text_columns(connection, table, fields):
    existing={row[1] for row in connection.execute(f"PRAGMA table_info({table})")}
    added=tuple(field for field in fields if field not in existing)
    for field in added:
        connection.execute(f"ALTER TABLE {table} ADD COLUMN {field} TEXT")
    return added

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
    _add_text_columns(connection, "security_alerts", ("observed_start", "observed_end", "evidence", *_ALERT_METADATA_COLUMNS))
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
    return timestamp.isoformat(timespec="nanoseconds") if pd.notna(timestamp) else None


def _as_utc(value):
    return normalize_event({"timestamp": value}, unlabelled_timezone=tzlocal())["timestamp_utc"]


def _normalize_stored_event(event, source_timezones):
    local_zone=tzlocal()
    if source_timezones is None:
        source_timezones={"local": local_zone, "remote_syslog": local_zone}
        unlabelled_timezone=local_zone
    else:
        unlabelled_timezone=None
    return normalize_event(event, source_timezones=source_timezones, unlabelled_timezone=unlabelled_timezone)


def _event_times(event, source_timezones):
    normalized=_normalize_stored_event(event, source_timezones)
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


def _metadata_sql_value(field, value):
    if field in _EVENT_IDENTITY_COLUMNS:
        return _identity_text(value)
    if field=="ingested_at":
        return _utc_text(value)
    value=json_safe_evidence(value)
    return str(value) if value is not None else None


def _migrate_event_metadata(connection):
    added=_add_text_columns(connection, "security_events", _EVENT_METADATA_COLUMNS)
    descriptive=tuple(field for field in added if field not in _EVENT_IDENTITY_COLUMNS)
    if descriptive:
        columns=("id", "timestamp", "log_source", "event_data", *_EVENT_METADATA_COLUMNS)
        rows=connection.execute(f"SELECT {', '.join(columns)} FROM security_events")
        setters=", ".join(f"{field}=?" for field in descriptive)
        while batch:=rows.fetchmany(500):
            updates=[]
            for row in batch:
                record=dict(zip(columns, row))
                normalized=normalize_event(record, trust_timestamp_utc=True)
                values=tuple(_metadata_sql_value(field, normalized[field]) for field in descriptive)
                if any(value is not None for value in values):
                    updates.append((*values, record["id"]))
            connection.executemany(f"UPDATE security_events SET {setters} WHERE id=?", updates)
   
    connection.execute("DROP INDEX IF EXISTS idx_security_events_external_identity")
    identity_index="""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_external_event_identity
        ON security_events(source_type, source_id, external_event_id)
        WHERE source_type IS NOT NULL AND source_id IS NOT NULL AND external_event_id IS NOT NULL
    """
    existing=connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_external_event_identity'"
    ).fetchone()
    if existing:
       
        def canonical(sql):
            return "".join((sql or "").casefold().split()).rstrip(";").replace("ifnotexists", "")

        if canonical(existing[0]) != canonical(identity_index):
            connection.execute("DROP INDEX idx_external_event_identity")
    connection.execute(identity_index)
    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_security_events_host_utc
        ON security_events(host_id, timestamp_utc, id)
    """)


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
        _migrate_event_metadata(connection)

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

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_alerts_device_lookup
            ON security_alerts(host_id, source_id, category, title, ip_address, status)
        """)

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
   
    normalized=_normalize_stored_event(event, source_timezones)
    source_type=normalized["source_type"]
    source_id=_identity_text(normalized["source_id"])
    external_event_id=_identity_text(normalized["external_event_id"])
    if external_event_id is not None and (source_type is None or source_id is None):
        raise ValueError("External event IDs require source_type and source_id.")
    if source_type=="elasticsearch" and (source_id is None or external_event_id is None):
        raise ValueError("Elasticsearch events require source_id and external_event_id.")
    initialize_database()
    timestamp, timestamp_utc=normalized.get("timestamp"), normalized["timestamp_utc"]
    now=pd.Timestamp.now(tz="UTC")
    source_fields={"log_source", "source_type", "source_id", "recording_source", "source_timestamp", "ingested_at", "external_event_id"}
   
    if timestamp is None and "timestamp" not in event and not source_fields.intersection(event) and not any(
        normalized.get(field) is not None for field in ("source_timestamp", "recording_source", "ingested_at")
    ):
        timestamp=timestamp_utc=now
        normalized["source_timestamp"]=now
   
    ingested_at=normalize_source_metadata({"ingested_at": event.get("ingested_at")})["ingested_at"]
    normalized["ingested_at"]=ingested_at if ingested_at is not None else now

    columns=("timestamp", "timestamp_utc", *_LEGACY_EVENT_COLUMNS, *_EVENT_METADATA_COLUMNS, "event_data")
    payload=event.get("event_data")
    extra_data=parse_event_data(payload)
    malformed_text=isinstance(payload, str) and not extra_data and "".join(payload.split()) not in ("", "{}")
    extra_data.update({key: value for key, value in event.items() if key not in columns})
    if malformed_text:
        extra_data["_raw_event_data"]=payload
    event_json=json.dumps(json_safe_evidence(extra_data), allow_nan=False, default=str)
    legacy_values=[json_safe_evidence(normalized.get(field)) for field in _LEGACY_EVENT_COLUMNS]
    raw_message=legacy_values[-1]
    if raw_message is not None and not isinstance(raw_message, str):
        legacy_values[-1]=json.dumps(raw_message, allow_nan=False, default=str)
    values=(str(timestamp), _utc_text(timestamp_utc), *legacy_values,
            *(_metadata_sql_value(field, normalized[field]) for field in _EVENT_METADATA_COLUMNS), event_json)

    with get_connection() as connection:
        cursor=connection.execute(
            f"""
            INSERT INTO security_events({', '.join(columns)})
            VALUES ({', '.join('?' for _ in columns)})
            ON CONFLICT(source_type, source_id, external_event_id)
            WHERE source_type IS NOT NULL AND source_id IS NOT NULL AND external_event_id IS NOT NULL
            DO NOTHING
            """,
            values,
        )
        return "inserted" if cursor.rowcount else "duplicate"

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
            parse_dates=_EVENT_DATE_COLUMNS,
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
            parse_dates=_EVENT_DATE_COLUMNS,
        )
    return events


def _get_events_in_window(start, end, *, include_start, host_id=None, source_id=None, source_type=None):
    start_operator=">=" if include_start else ">"
    filters=[f"timestamp_utc {start_operator} ?", "timestamp_utc <= ?"]
    params=[_utc_text(start), _utc_text(end)]
    for field, value in (("host_id", host_id), ("source_id", source_id)):
        if value is not None:
            identity=_identity_text(value)
            if identity is None:
                raise ValueError(f"{field} must be a nonblank string or an integer.")
            filters.append(f"{field}=?")
            params.append(identity)
            
    if source_type is not None:
        normalized_type=normalize_source_metadata({"source_type": source_type})["source_type"]
        if normalized_type is None:
            raise ValueError("Invalid source_type.")
        filters.append("source_type=?")
        params.append(normalized_type)
    initialize_database()
    with get_connection() as connection:
        return pd.read_sql_query(
            f"""
            SELECT * FROM security_events
            WHERE {' AND '.join(filters)}
            ORDER BY timestamp_utc ASC, id ASC
            """,
            connection,
            params=params,
            parse_dates=_EVENT_DATE_COLUMNS,
        )


def get_recent_events(minutes: int=10, *, host_id=None, source_id=None, source_type=None):
    """Return an inclusive lookback window, optionally scoped by device and source."""
    duration=pd.Timedelta(minutes=minutes)
    if pd.isna(duration) or duration<pd.Timedelta(0):
        raise ValueError("Lookback minutes must be nonnegative.")
    end=pd.Timestamp.now(tz="UTC")
    return _get_events_in_window(
        end-duration, end, include_start=True, host_id=host_id, source_id=source_id, source_type=source_type,
    )


def get_events_since(start_time, end_time=None, *, host_id=None, source_id=None, source_type=None):
    """Return events in (start, end], optionally scoped by device and source."""
    start=_as_utc(start_time)
    end=pd.Timestamp.now(tz="UTC") if end_time is None else _as_utc(end_time)
    if pd.isna(start) or pd.isna(end) or start>end:
        raise ValueError("Invalid verification time range.")
    return _get_events_in_window(
        start, end, include_start=False, host_id=host_id, source_id=source_id, source_type=source_type,
    )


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
    metadata=normalize_source_metadata(alert)
    host_id, hostname, source_id, source_type, collector_host=(
        _metadata_sql_value(field, metadata[field]) for field in _ALERT_METADATA_COLUMNS
    )

    with get_connection() as connection:
       
        connection.execute("BEGIN IMMEDIATE")
        existing_alert=None

        if host_id is not None or hostname is not None or (source_id is None and source_type is None):
            existing_alert=connection.execute(
                """
                SELECT id, first_seen, last_seen, timestamp
                FROM security_alerts
                WHERE category=? AND title=?
                AND COALESCE(ip_address, '')=COALESCE(?, '')
                AND host_id IS ? AND source_id IS ?
                AND (host_id IS NOT NULL OR hostname COLLATE NOCASE IS ?)
                AND source_type IS ?
                AND status='Active'
                ORDER BY id DESC
                LIMIT 1
                """,
                (category, title, ip_address, host_id, source_id, hostname, source_type),
            ).fetchone()

        if existing_alert is not None:
            alert_id, first_seen, last_seen, latest_snapshot=existing_alert
            first=_as_utc(first_seen)
            last=_as_utc(last_seen)
            latest=_as_utc(latest_snapshot)
            first_text=_utc_text(min(first, timestamp)) if pd.notna(first) else timestamp_text
            newest=max((value for value in (latest, last) if pd.notna(value)), default=pd.NaT)
            if pd.isna(newest) or timestamp>newest:
            
                connection.execute(
                    """
                    UPDATE security_alerts
                    SET timestamp=?, first_seen=?, last_seen=?, severity=?, description=?, risk_score=?,
                        observed_start=?, observed_end=?, evidence=?, occurrence_count=occurrence_count+1,
                        hostname=COALESCE(?, hostname), source_type=COALESCE(?, source_type),
                        collector_host=COALESCE(?, collector_host)
                    WHERE id=?
                    """,
                    (timestamp_text, first_text, timestamp_text, severity, description, risk_score,
                     observed_start, observed_end, evidence_json, hostname, source_type, collector_host, alert_id),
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
                status,
                host_id,
                hostname,
                source_id,
                source_type,
                collector_host
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                host_id,
                hostname,
                source_id,
                source_type,
                collector_host,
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


def get_incident_evidence(alert_id: int):
    
    initialize_database()
    with get_connection() as connection:
        row=connection.execute("SELECT evidence FROM security_alerts WHERE id=?", (int(alert_id),)).fetchone()
    if row is None:
        raise ValueError(f"Incident {alert_id} does not exist.")
    return _decode_evidence(row[0])


def get_security_alerts():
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

def save_incident_verification(
    alert_id:int, result:str, details:str, events_checked:int, fix_attempted_at=None, *, checked_at=None,
):
    initialize_database()

    checked_at=_utc_text(pd.Timestamp.now(tz="UTC") if checked_at is None else _as_utc(checked_at))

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




