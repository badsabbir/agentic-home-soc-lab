"""Alerts page data for the SOC Console (step 4).

The console reads the triage app's own database, and reads it **read-only**: the connection is opened
with mode=ro, so a bug in the dashboard can never damage or lock the thing that does alert triage.
Nothing is written back; the console only looks.

Everything shown here already exists on ai-mw:
  ~/triage-app/data/triage.db   the alert list and its status
  ~/triage-app/reports/<stamp>.json   the full AI report for one alert
"""
import json
import re
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

import lab
from status import IRIS_HOST

TRIAGE_DIR = Path("/home/sabbir/triage-app")
DB_FILE = TRIAGE_DIR / "data" / "triage.db"
REPORTS_DIR = TRIAGE_DIR / "reports"
STAMP = re.compile(r"^[0-9]{8}-[0-9]{6}$")       # the triage app names every alert like 20261209-001530
CACHE_SECONDS = 15
_cache = {"time": 0.0, "data": None}
_lock = threading.Lock()


def iris_link(alert_id):
    """The same link the Discord bot builds, so both tools point at the same IRIS page."""
    return f"https://{IRIS_HOST}/alerts?alert_ids={alert_id}&cid=1" if alert_id else None


def _connect():
    if not DB_FILE.exists():
        raise RuntimeError(f"no triage database at {DB_FILE}")
    connection = sqlite3.connect(f"file:{DB_FILE}?mode=ro", uri=True, timeout=5)
    connection.row_factory = sqlite3.Row
    return connection


def _pretty(stamp):
    """20261209-001530 -> 09 Dec 00:15"""
    try:
        return datetime.strptime(stamp, "%Y%m%d-%H%M%S").strftime("%d %b %H:%M")
    except ValueError:
        return stamp


def _alert_row(row):
    return {"stamp": row["stamp"],
            "when": _pretty(row["stamp"]),
            "name": row["alert_name"] or "unknown alert",
            "host": row["host"] or "-",
            "status": row["status"],
            "severity": row["severity"],
            "decision": row["decision"],
            "note": row["note"],
            "iris_status": row["iris_status"],
            "iris_id": row["iris_alert_id"],
            "iris_link": iris_link(row["iris_alert_id"])}


def recent_alerts(limit=60):
    with _connect() as connection:
        rows = connection.execute(
            "SELECT * FROM alerts ORDER BY stamp DESC LIMIT ?", (limit,)).fetchall()
    return [_alert_row(row) for row in rows]


def summary():
    """Counts the Alerts page and the Overview tiles both need."""
    day_ago = (datetime.now() - timedelta(days=1)).strftime("%Y%m%d-%H%M%S")
    counts = {"total": 0, "today": 0, "waiting": 0, "running": 0, "failed": 0,
              "escalate": 0, "close": 0, "more_data": 0,
              "high": 0, "medium": 0, "low": 0, "in_iris": 0, "iris_failed": 0}
    with _connect() as connection:
        for row in connection.execute("SELECT stamp, status, severity, decision, iris_status,"
                                      " iris_alert_id FROM alerts"):
            counts["total"] += 1
            if row["stamp"] >= day_ago:
                counts["today"] += 1
            if row["status"] in ("waiting", "running", "failed"):
                counts[row["status"]] += 1
            decision = {"Escalate": "escalate", "Close": "close",
                        "Need more data": "more_data"}.get(row["decision"])
            if decision:
                counts[decision] += 1
            severity = (row["severity"] or "").lower()
            if severity in ("high", "medium", "low"):
                counts[severity] += 1
            if row["iris_alert_id"]:
                counts["in_iris"] += 1
            elif row["iris_status"] == "failed":
                counts["iris_failed"] += 1
    return counts


EVENT_TIME = re.compile(r"^time: (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", re.MULTILINE)


def jump(host, facts, stamp):
    """Where "Show the logs around this" points (2026-12-20): the event time from the facts (else the moment the
    triage app received it), and how to find the machine's logs. win-target's own logs carry its host name;
    every other lab machine is found by its IP, because Suricata stores all its events under ai-mw.
    Only values from lab.json leave this function; the report's text never does."""
    found = EVENT_TIME.search(facts or "")
    if found:
        around = found.group(1)
    else:
        moment = datetime.strptime(stamp, "%Y%m%d-%H%M%S")
        around = moment.strftime("%Y-%m-%d %H:%M:%S")
    machine = lab.machine(str(host or "").strip().lower())
    link = {"around": around, "host": None, "ip": None, "index": "everything"}
    if machine and machine.get("logs_as"):
        link["host"] = machine["logs_as"]
    elif machine:
        link["ip"] = machine["ip"]
    return link


def report_for(stamp):
    """One alert's full AI report. The stamp is checked twice: it must look like a stamp AND exist
    in the database, so nobody can ask the console for another file on the disk."""
    if not STAMP.match(stamp or ""):
        return None
    with _connect() as connection:
        row = connection.execute("SELECT * FROM alerts WHERE stamp = ?", (stamp,)).fetchone()
    if row is None:
        return None
    detail = _alert_row(row)
    report_file = REPORTS_DIR / f"{stamp}.json"
    if report_file.exists():
        try:
            report = json.loads(report_file.read_text())
        except (json.JSONDecodeError, OSError) as problem:
            detail["report_problem"] = f"could not read the report file: {problem}"
            return detail
        ai = report.get("ai") or {}
        detail["report"] = {"summary": ai.get("summary"),
                            "severity_reason": ai.get("severity_reason"),
                            "evidence": ai.get("evidence") or [],
                            "mitre": ai.get("mitre") or [],
                            "questions": ai.get("questions_to_answer") or [],
                            "recommendation": ai.get("recommendation"),
                            "safety_changes": report.get("safety_changes") or [],
                            "pipeline_status": report.get("status")}
        detail["jump"] = jump(detail.get("host"), report.get("facts_sent_to_ai"), stamp)
    if "jump" not in detail:
        detail["jump"] = jump(detail.get("host"), "", stamp)
    return detail


def get_alerts(force=False):
    with _lock:
        if not force and _cache["data"] and time.time() - _cache["time"] < CACHE_SECONDS:
            return _cache["data"]
        try:
            from stats import get_stats   # here, not at the top: stats.py imports this module
            data = {"generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "counts": summary(), "alerts": recent_alerts(), "stats": get_stats(), "problem": None}
        except (RuntimeError, sqlite3.Error) as problem:
            data = {"generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "counts": None, "alerts": None, "problem": str(problem)}
        _cache.update(time=time.time(), data=data)
        return data
