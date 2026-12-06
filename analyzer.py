from collections import Counter, deque
from itertools import groupby

import numpy as np
import pandas as pd


REQUIRED_COLUMNS={
    "timestamp","username","ip_address","status"
}
#loads records from CSV file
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

#check data has all required cols
def validate_cols(logs:pd.DataFrame)->None:
     missing_cols=REQUIRED_COLUMNS - set(logs.columns)

     if missing_cols:
          missing=", ".join(sorted(missing_cols))

          raise ValueError(f"These columns are missing in your CSV file: {missing} ")   

#cleans records before analyzing
def clean_logs(logs:pd.DataFrame)-> pd.DataFrame:
     clean=logs.copy()

     clean.columns=(clean.columns.str.strip().str.lower())

     validate_cols(clean)

     clean["username"]=(clean["username"].astype("string").str.strip().str.lower())
     clean["ip_address"]=(clean["ip_address"].astype("string").str.strip())
     clean["status"]=(clean["status"].astype("string").str.strip().str.lower())
     clean["timestamp"]=(clean["timestamp"].astype("string").str.strip())
     # Normalize offsets to UTC, then match store_events' timezone-naive timestamps.
     clean["timestamp"]=pd.to_datetime(
          clean["timestamp"], format="mixed", errors="coerce", utc=True,
     ).dt.tz_localize(None)

     clean=clean.replace("",pd.NA) #empty strings into missing vals

     clean=clean.dropna(subset=[
          "timestamp", "username", "ip_address", "status"
     ])

     clean=clean[clean["status"].isin(["success", "failed"])]

     clean=clean.reset_index(drop=True)

     return clean

def _daily_failure_bursts(failures: pd.DataFrame):
     """Yield daily burst stats for one IP, using each window's end date."""
     window=deque()
     user_counts=Counter()
     current_date=None
     max_failed=0
     brute_force=False
     five_minutes=pd.Timedelta(minutes=5)
     events=failures[["timestamp", "username"]].itertuples(index=False, name=None)

     # Evaluate after all failures at a timestamp so ties are order-independent.
     for timestamp, batch in groupby(events, key=lambda event: event[0]):
          date=timestamp.date()
          if date!=current_date:
               if current_date is not None:
                    yield current_date, max_failed, brute_force
               current_date=date
               max_failed=0
               brute_force=False
               # Keep the active window so failures just before midnight still count.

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
          if len(window)>=5 and len(user_counts)<=2:
               brute_force=True

     if current_date is not None:
          yield current_date, max_failed, brute_force

#summarize IP login activity
def ip_activity(logs:pd.DataFrame)->pd.DataFrame:

     analysis=logs.copy()

     analysis["failed"]=(
          analysis["status"]=="failed"
     ).astype(int)
     analysis["failed_username"]=analysis["username"].where(analysis["failed"].eq(1))

     #mark login attempts during sus times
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
     ip_sum["password_spray_potential"]=ip_sum["unique_failed_users"].ge(5)

     return ip_sum

def non_neg_score(values: pd.Series)->np.ndarray:
     nums=values.to_numpy(dtype=float)
     avg=np.mean(nums)
     std=np.std(nums)

     if std==0:
          return np.zeros(len(nums))
     score=(nums-avg)/std

     return np.maximum(score,0)

def anom_score(ip_sum: pd.DataFrame)-> pd.DataFrame:
     score=ip_sum.copy()
     if score.empty:
          score["anomaly_score"]=pd.Series(dtype=float)
          score["suspicious"]=pd.Series(dtype=bool)
          score["risk_level"]=pd.Series(dtype="string")
          return score

     fails_score=non_neg_score(score["failed_attempts"])
     sus_users=non_neg_score(score["unique_users"])
     fast_score=non_neg_score(score["max_failed_5min"])
     sus_hour_score=non_neg_score(score["off_hour_attempts"])

     #total score
     score["anomaly_score"]=(
          fails_score+(sus_users*0.75)+fast_score+(sus_hour_score*0.50)
     )

     score.loc[score["brute_force_potential"], "anomaly_score"]+=1.0

     score.loc[score["password_spray_potential"], "anomaly_score"]+=1.0

     # The alert engine treats either authentication rule as High severity.
     rule_detected=score["brute_force_potential"] | score["password_spray_potential"]
     conditions=[
          rule_detected | (score["anomaly_score"]>=3.0),
          score["anomaly_score"]>=1.5,
     ]
     lvls=[
          "High",
          "Medium",
     ]
     risk_level=np.select(conditions, lvls, default="Low")
     score["suspicious"]=risk_level!="Low"
     score["risk_level"]=risk_level

     #most sus goes first
     return score.sort_values(
          by="anomaly_score",
          ascending=False,
     ).reset_index(drop=True)






     

