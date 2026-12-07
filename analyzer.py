from collections import Counter, deque
from itertools import groupby
import logging

import numpy as np
import pandas as pd

from event_normalizer import normalize_events, normalize_source_metadata


BRUTE_FORCE_FAILURE_THRESHOLD=5
BRUTE_FORCE_MAX_ACCOUNTS=2
PASSWORD_SPRAY_ACCOUNT_THRESHOLD=5
MEDIUM_ANOMALY_THRESHOLD=1.5
HIGH_ANOMALY_THRESHOLD=3.0
AUTH_ANOMALY_WEIGHTS={
     "failed_attempts": 1.0,
     "unique_users": 0.75,
     "max_failed_5min": 1.0,
     "off_hour_attempts": 0.50,
}

REQUIRED_COLUMNS={
    "timestamp","username","ip_address","status"
}

SCOPE_COLUMNS=(
     "source_type",
     "source_id",
     "host_id",
     "hostname",
     "collector_host",
)

logger=logging.getLogger(__name__)


def load_logs(file_path:str)->pd.DataFrame:
    try:
        logs=pd.read_csv(file_path)
    except FileNotFoundError as error:
        raise ValueError(
            f"File not found: {file_path}"
        ) from error
    except pd.errors.EmptyDataError as error:
        raise ValueError("The CSV file is empty.") from error
    except pd.errors.ParserError as error:
        raise ValueError("The file could not be read.") from error

    return logs


def validate_cols(logs:pd.DataFrame)->None:
     missing_cols=REQUIRED_COLUMNS - set(logs.columns)

     if missing_cols:
          missing=", ".join(sorted(missing_cols))

          raise ValueError(f"These columns are missing in your CSV file: {missing} ")


def clean_logs(logs:pd.DataFrame, *, source_timezones=None)->pd.DataFrame:
     clean=logs.copy()
     clean.columns=clean.columns.str.strip().str.lower()

     validate_cols(clean)

     clean=normalize_events(
          clean,
          source_timezones=source_timezones,
          unlabelled_timezone="UTC",
          trust_timestamp_utc="timestamp_utc" in clean.columns,
     )

     clean["username"]=clean["username"].astype("string").str.strip().str.lower()
     clean["ip_address"]=clean["ip_address"].astype("string").str.strip()
     clean["status"]=clean["status"].astype("string").str.strip().str.lower()
     clean["timestamp"]=clean["timestamp_utc"].dt.tz_localize(None)

     clean=clean.replace("", pd.NA)

     clean=clean.dropna(subset=[
          "timestamp", "username", "ip_address", "status"
     ])

     clean=clean[clean["status"].isin(["success", "failed"])]

     return clean.reset_index(drop=True)


def device_scope_key(record):
     meta=normalize_source_metadata(record)
     source_type=meta["source_type"]
     source_id=None if meta["source_id"] is None else str(meta["source_id"])
     host_id=meta["host_id"]
     hostname=meta["hostname"]

     #remote deployments require a source ID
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


def device_partitions(events:pd.DataFrame):
     """Yield (scope metadata, rows) without combining different devices."""
     groups={}
     skipped=0

     for position, row in enumerate(events.to_dict("records")):
          key=device_scope_key(row)
          if key is None:
               skipped+=1
               continue

          meta=normalize_source_metadata(row)
          source_type, source_id, identity_type, identity=key
          scope={
               "source_type": source_type,
               "source_id": source_id,
               "host_id": identity if identity_type=="id" else None,
               "hostname": identity if identity_type=="hostname" else meta["hostname"],
               "collector_host": meta["collector_host"],
          }

          if key not in groups:
               groups[key]=(scope, [])

          groups[key][1].append(position)

     if skipped:
          logger.warning(
               "Excluded %s events or summaries with incomplete device identity",
               skipped,
          )

     for scope, positions in groups.values():
          yield scope, events.iloc[positions].copy()


def _daily_failure_bursts(failures: pd.DataFrame):
     window=deque()
     user_counts=Counter()
     current_date=None
     max_failed=0
     brute_force=False
     five_minutes=pd.Timedelta(minutes=5)
     events=failures[["timestamp", "username"]].itertuples(index=False, name=None)

     for timestamp, batch in groupby(events, key=lambda event: event[0]):
          date=timestamp.date()
          if date!=current_date:
               if current_date is not None:
                    yield current_date, max_failed, brute_force
               current_date=date
               max_failed=0
               brute_force=False

          cutoff=timestamp-five_minutes
          while window and window[0][0]<=cutoff:
               _, username=window.popleft()
               user_counts[username]-=1
               if user_counts[username]==0:
                    del user_counts[username]

          for event in batch:
               window.append(event)
               user_counts[event[1]]+=1

          max_failed=max(max_failed, len(window))
          if len(window)>=BRUTE_FORCE_FAILURE_THRESHOLD and len(user_counts)<=BRUTE_FORCE_MAX_ACCOUNTS:
               brute_force=True

     if current_date is not None:
          yield current_date, max_failed, brute_force


def _ip_activity_single_device(logs:pd.DataFrame)->pd.DataFrame:

     analysis=logs.copy()

     analysis["failed"]=(
          analysis["status"]=="failed"
     ).astype(int)
     analysis["failed_username"]=analysis["username"].where(analysis["failed"].eq(1))

     analysis["date"]=analysis["timestamp"].dt.date
     analysis["hour"]=analysis["timestamp"].dt.hour
     analysis["off_hours"]=(((analysis["hour"]<6)|(analysis["hour"]>=22)).astype(int))


     keys=["ip_address", "date"]
     logs_failed=analysis[analysis["failed"]==1].sort_values("timestamp")
     failure_stats=[
          (ip_address, date, max_failed, brute_force)
          for ip_address, failures in logs_failed.groupby("ip_address")
          for date, max_failed, brute_force in _daily_failure_bursts(failures)
     ]

     ip_sum= (
          analysis.groupby(keys,as_index=False).agg(
               total_attempts=("status", "size"),
               failed_attempts=("failed", "sum"),
               unique_users=("username","nunique"),
               unique_failed_users=("failed_username", "nunique"),
               off_hour_attempts=("off_hours", "sum"),
          )
     )
     failure_sum=pd.DataFrame(
          failure_stats,
          columns=keys+["max_failed_5min", "brute_force"],
     )
     ip_sum=ip_sum.merge(failure_sum, on=keys, how="left")
     ip_sum["max_failed_5min"]=ip_sum["max_failed_5min"].astype("Int64").fillna(0).astype(int)

     ip_sum["successful_attempts"]=ip_sum["total_attempts"]-ip_sum["failed_attempts"]
     ip_sum["failure_rate"]=(
          ip_sum["failed_attempts"]/ip_sum["total_attempts"]*100
     ).round(1)

     ip_sum["brute_force_potential"]=ip_sum.pop("brute_force").eq(True)
     ip_sum["password_spray_potential"]=ip_sum["unique_failed_users"].ge(PASSWORD_SPRAY_ACCOUNT_THRESHOLD)

     return ip_sum


def ip_activity(logs:pd.DataFrame)->pd.DataFrame:
     summaries=[]

     for scope, device_logs in device_partitions(logs):
          summary=_ip_activity_single_device(device_logs)
          for field, value in scope.items():
               summary[field]=value
          summaries.append(summary)

     if summaries:
          return pd.concat(summaries, ignore_index=True)

     empty=_ip_activity_single_device(logs.iloc[:0])
     for field in SCOPE_COLUMNS:
          empty[field]=pd.Series(dtype=object)
     return empty


def non_neg_score(values: pd.Series)->np.ndarray:
     nums=values.to_numpy(dtype=float)
     avg=np.mean(nums)
     std=np.std(nums)

     if std==0:
          return np.zeros(len(nums))
     score=(nums-avg)/std

     return np.maximum(score,0)

def auth_anomaly_decision(row):
     risk, score=row.get("risk_level"), row.get("statistical_anomaly_score")
     if not isinstance(risk, str) or risk not in ("Low", "Medium", "High"):
          return None
     if not isinstance(score, (int, float, np.integer, np.floating)) or not np.isfinite(score):
          return None
     return bool(risk in ("Medium", "High") and score>=MEDIUM_ANOMALY_THRESHOLD)


def _anom_score_single_device(ip_sum:pd.DataFrame)->pd.DataFrame:
     score=ip_sum.copy()
     if score.empty:
          score["statistical_anomaly_score"]=pd.Series(dtype=float)
          score["anomaly_score"]=pd.Series(dtype=float)
          score["suspicious"]=pd.Series(dtype=bool)
          score["risk_level"]=pd.Series(dtype="string")
          return score

     score["statistical_anomaly_score"]=sum(
          non_neg_score(score[field])*weight for field, weight in AUTH_ANOMALY_WEIGHTS.items()
     )
     score["anomaly_score"]=score["statistical_anomaly_score"]

     score.loc[score["brute_force_potential"], "anomaly_score"]+=1.0

     score.loc[score["password_spray_potential"], "anomaly_score"]+=1.0

     rule_detected=score["brute_force_potential"] | score["password_spray_potential"]
     conditions=[
          rule_detected | (score["anomaly_score"]>=HIGH_ANOMALY_THRESHOLD),
          score["anomaly_score"]>=MEDIUM_ANOMALY_THRESHOLD,
     ]
     lvls=[
          "High",
          "Medium",
     ]
     risk_level=np.select(conditions, lvls, default="Low")
     score["suspicious"]=risk_level!="Low"
     score["risk_level"]=risk_level

     return score.sort_values(
          by="anomaly_score",
          ascending=False,
     ).reset_index(drop=True)


def anom_score(ip_sum:pd.DataFrame)->pd.DataFrame:
     scores=[
          _anom_score_single_device(device_summary)
          for _, device_summary in device_partitions(ip_sum)
     ]

     if not scores:
          return _anom_score_single_device(ip_sum.iloc[:0])

     return pd.concat(scores, ignore_index=True).sort_values(
          by="anomaly_score",
          ascending=False,
     ).reset_index(drop=True)

