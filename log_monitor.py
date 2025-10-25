#!/usr/bin/env python3
"""
log_monitor.py

Simple log monitoring and alerting script for the CYB333 project.
"""

import re
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta
import csv
import os

# Configurable thresholds
FAILED_LOGIN_THRESHOLD = 5
FAILED_WINDOW_SECONDS = 300
ERROR_SPIKE_THRESHOLD = 10
ERROR_WINDOW_SECONDS = 300

# Regex patterns
TIMESTAMP_RE = r'(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
FAILED_LOGIN_RE = re.compile(rf'{TIMESTAMP_RE}.*Failed password.*from (?P<ip>\d+\.\d+\.\d+\.\d+).*user (?P<user>\S+)', re.IGNORECASE)
SUCCESS_ROOT_RE = re.compile(rf'{TIMESTAMP_RE}.*Accepted password.*for (?P<user>\S+).*from (?P<ip>\d+\.\d+\.\d+\.\d+)', re.IGNORECASE)
ERROR_RE = re.compile(rf'{TIMESTAMP_RE}.*ERROR.*from (?P<ip>\d+\.\d+\.\d+\.\d+)', re.IGNORECASE)

ALERT_LOG = "alerts.log"
SUMMARY_CSV = "alerts_summary.csv"


def parse_timestamp(ts_str):
    try:
        return datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
    except Exception:
        return None


def alert(msg):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{ts} ALERT: {msg}"
    print(line)
    with open(ALERT_LOG, "a") as f:
        f.write(line + "\n")


def process_log_file(path):
    if os.path.exists(ALERT_LOG):
        os.remove(ALERT_LOG)
    if os.path.exists(SUMMARY_CSV):
        os.remove(SUMMARY_CSV)

    failed_attempts_by_ip = defaultdict(deque)
    error_events_by_ip = defaultdict(deque)
    alerts = []

    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            # Failed login
            m = FAILED_LOGIN_RE.search(line)
            if m:
                ts = parse_timestamp(m.group("ts"))
                ip = m.group("ip")
                user = m.group("user")
                if ts:
                    dq = failed_attempts_by_ip[ip]
                    dq.append(ts)
                    cutoff = ts - timedelta(seconds=FAILED_WINDOW_SECONDS)
                    while dq and dq[0] < cutoff:
                        dq.popleft()
                    if len(dq) >= FAILED_LOGIN_THRESHOLD:
                        msg = f"High number of failed logins from {ip} (user {user}) — {len(dq)} attempts"
                        alert(msg)
                        alerts.append(("FAILED_LOGIN_SPIKE", ts.isoformat(), ip, user, len(dq)))
                        dq.clear()
                continue

            # Successful root/admin login
            m2 = SUCCESS_ROOT_RE.search(line)
            if m2:
                ts = parse_timestamp(m2.group("ts"))
                user = m2.group("user")
                ip = m2.group("ip")
                if user.lower() in ("root", "admin", "administrator"):
                    msg = f"Possible privileged login detected: user {user} from {ip} at {ts}"
                    alert(msg)
                    alerts.append(("PRIV_LOGIN", ts.isoformat() if ts else "", ip, user, "N/A"))
                continue

            # ERROR spike
            m3 = ERROR_RE.search(line)
            if m3:
                ts = parse_timestamp(m3.group("ts"))
                ip = m3.group("ip")
                if ts:
                    dq = error_events_by_ip[ip]
                    dq.append(ts)
                    cutoff = ts - timedelta(seconds=ERROR_WINDOW_SECONDS)
                    while dq and dq[0] < cutoff:
                        dq.popleft()
                    if len(dq) >= ERROR_SPIKE_THRESHOLD:
                        msg = f"Error spike detected from {ip}: {len(dq)} ERRORs"
                        alert(msg)
                        alerts.append(("ERROR_SPIKE", ts.isoformat(), ip, "N/A", len(dq)))
                        dq.clear()
                continue

    if alerts:
        with open(SUMMARY_CSV, "w", newline="", encoding="utf-8") as csvfile:
            writer = csv.writer(csvfile)
            writer.writerow(["alert_type", "timestamp", "ip", "user", "count_or_detail"])
            for row in alerts:
                writer.writerow(row)
    else:
        print("No alerts detected.")

    print(f"\nDone. Alerts written to {ALERT_LOG} and summary to {SUMMARY_CSV}.")


def main():
    if len(sys.argv) < 2:
        print("Usage: python log_monitor.py <logfile>")
        sys.exit(1)
    logpath = sys.argv[1]
    if not os.path.exists(logpath):
        print(f"Log file not found: {logpath}")
        sys.exit(2)
    process_log_file(logpath)


if __name__ == "__main__":
    main()
