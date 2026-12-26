#!/usr/bin/env python3
"""Create a reproducible authentication dataset using documentation-only addresses."""
import argparse
import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path

COLUMNS = ("event_id","timestamp","username","source_ip","result","service")
USERS = ("avery.brooks","jordan.ellis","morgan.patel","casey.nguyen","taylor.reed",
         "riley.chen","cameron.ortiz","jamie.rivera","drew.bennett","quinn.park",
         "skyler.hayes","alex.morgan","samira.khan","elliot.james","rowan.kim",
         "sydney.cole","parker.lewis","reese.martin","blair.wilson","jules.robinson")
SERVICES = ("vpn","ssh","webmail","identity")

def rows():
    start = datetime(2026,1,1,8,tzinfo=timezone.utc)
    records = []
    def add(stamp, username, address, result, service):
        records.append((f"AUTH-{len(records)+1:05d}",stamp.isoformat().replace("+00:00","Z"),
                        username,address,result,service))
    for i in range(1000):
        day, offset = divmod(i,100)
        timestamp = start + timedelta(days=day,minutes=offset*5)
        add(timestamp,USERS[i%len(USERS)],f"192.0.2.{i%100+1}",
            "failure" if i%17==0 else "success",SERVICES[i%4])
    burst = datetime(2026,1,12,10,tzinfo=timezone.utc)
    for i in range(5):
        add(burst+timedelta(minutes=i),"avery.brooks","198.51.100.20","failure","vpn")
    add(burst+timedelta(minutes=5),"avery.brooks","198.51.100.20","success","vpn")
    spray = datetime(2026,1,12,11,tzinfo=timezone.utc)
    for i in range(6):
        add(spray+timedelta(minutes=i),USERS[i+4],"198.51.100.30","failure","identity")
    add(datetime(2026,1,12,2,30,tzinfo=timezone.utc),"rowan.kim","203.0.113.42","success","webmail")
    return sorted(records,key=lambda row:(row[1],row[0]))

def main():
    parser = argparse.ArgumentParser(description="Create reference authentication log")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parents[1]/"data/authentication.csv")
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w",newline="",encoding="utf-8") as handle:
        writer = csv.writer(handle,lineterminator="\n")
        writer.writerow(COLUMNS)
        writer.writerows(rows())
    print(f"Wrote {len(rows())} authentication events: {args.output}")

if __name__ == "__main__":
    main()
