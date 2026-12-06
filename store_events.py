import json
import sqlite3
from pathlib import Path
import pandas as pd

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


        """
    )
        

def initialize_database():
    with get_connection() as connection:
        connection.execute(
            """ 
            CREATE TABLE IF NOT EXISTS security_events(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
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

def save_security_event(event:dict):

    initialize_database()

    timestamp=event.get("timestamp", pd.Timestamp.now())

    known_fields={
        "timestamp",
        "username",
        "ip_address",
        "status",
        "event_type",
        "source_ip",
        "log_source",
        "raw_message",
    }

    extra_data={
        key:value for key, value in event.items()
        if key not in known_fields
    }

    with get_connection() as connection:

        connection.execute(
            """ 
            INSERT INTO security_events(
                timestamp,
                username,
                ip_address,
                status,
                event_type,
                source_ip,
                log_source,
                raw_message,
                event_data
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(timestamp),
                event.get("username"),
                event.get("ip_address"),
                event.get("status"),
                event.get("event_type"),
                event.get("source_ip"),
                event.get("log_source"),
                event.get("raw_message"),
                json.dumps(
                    extra_data,
                    default=str,

                ),
            ),
        )

def get_security_events():

    initialize_database()

    with get_connection() as connection:
        events=pd.read_sql_query(
            """
            SELECT *
            FROM security_events
            ORDER BY timestamp DESC
            """,
            connection,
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
        )
    return events

def get_recent_events(minutes: int=10):
    initialize_database()

    current_time=pd.Timestamp.now()

    cutoff=(current_time - pd.Timedelta(minutes=minutes))
    with get_connection() as connection:
        events=pd.read_sql_query(
            """
            SELECT *
            FROM security_events
            WHERE datetime(timestamp) >= datetime(?)
            AND datetime(timestamp) <= datetime(?)
            ORDER BY datetime(timestamp) ASC
            """,
            connection,
            params=(str(cutoff),
                    str(current_time),
            ),
        )

        if not events.empty:
            timestamps=pd.to_datetime(
                events["timestamp"], errors="coerce",
            )
            events=events[(timestamps>=cutoff)&(timestamps<=current_time)].copy()
    return events

def get_events_since(start_time, end_time=None):
    initialize_database()

    start=pd.Timestamp(start_time)
    end=pd.Timestamp.now() if end_time is None else pd.Timestamp(end_time)

    if pd.isna(start) or pd.isna(end) or start > end:
        raise ValueError("Invalid verification time range.")

    with get_connection() as connection:
        events=pd.read_sql_query(
            """
            SELECT *
            FROM security_events
            WHERE datetime(timestamp) >= datetime(?)
                AND datetime(timestamp) <= datetime(?)
            ORDER BY datetime(timestamp) ASC
            """,
            connection,
            params=(str(start),str(end)),
        )
    if not events.empty:
        events["timestamp"]=pd.to_datetime(
            events["timestamp"], errors="coerce"
        )
        events=events[
            (events["timestamp"] > start)&
            (events["timestamp"]<=end)
        ].copy()

    return events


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
    timestamp=pd.Timestamp.now()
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

def save_or_update_alert(alert:dict):
    initialize_database()

    timestamp=alert.get("timestamp", pd.Timestamp.now())

    severity=alert.get("severity", "Low")

    category=alert.get("category", "Unknown")

    title=alert.get("title", "Unknown Alert")

    ip_address=alert.get("ip_address")

    description=alert.get("description")

    risk_score=alert.get("risk_score", 0)

    with get_connection() as connection:
        exisiting_alert=connection.execute(
            """
            SELECT id, occurrence_count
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

        if exisiting_alert is not None:
            alert_id=exisiting_alert[0]
            connection.execute(
                """
                UPDATE security_alerts
                SET 
                    timestamp = ?,
                    last_seen=?,
                    severity=?,
                    description=?,
                    risk_score=?,
                    occurrence_count= occurrence_count + 1
                WHERE id = ?
                """,
                (
                    str(timestamp),
                    str(timestamp),
                    severity,
                    description,
                    risk_score,
                    alert_id,
                ),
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
                occurrence_count,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(timestamp),
                str(timestamp),
                str(timestamp),
                severity,
                category,
                title,
                ip_address,
                description,
                risk_score,
                1,
                "Active",
            ),
        )
        return "inserted"

def save_security_alert(alert:dict):

    return save_or_update_alert(alert)

def get_security_alerts():

    initialize_database()

    with get_connection() as connection:
        alerts=pd.read_sql_query(
            """
            SELECT * 
            FROM security_alerts
            ORDER BY timestamp DESC """,

            connection,
        )

    return alerts

def mark_stale_alerts_inactive(minutes: int =15):
    initialize_database()
    current_time=pd.Timestamp.now()
    cutoff_time=(current_time-pd.Timedelta(minutes=minutes))

    with get_connection() as connection:
        cursor=connection.execute(
            """
            UPDATE security_alerts SET status='Inactive', inactive_at=?
            WHERE status='Active'
            AND datetime(last_seen)<datetime(?)
            """,
            (
                str(current_time),
                str(cutoff_time),
            ),
        )
        inactive_count=cursor.rowcount
    return inactive_count



def resolve_stale_alerts(minutes:int=15):
    
    return mark_stale_alerts_inactive(minutes)

def save_incident_verification(alert_id:int, result:str, details:str, events_checked:int, fix_attempted_at=None):
    initialize_database()

    checked_at=pd.Timestamp.now()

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
                (
                    str(pd.Timestamp(fix_attempted_at))
                    if fix_attempted_at is not None
                    else None
                ),
                str(checked_at),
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

    current_time=str(pd.Timestamp.now())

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




