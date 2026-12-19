"""Numbers for the Alerts page (Phase 6, 2026-12-19): alerts per day, noisiest alarms, AI quality and
time to detect.

Everything comes from what the triage app already keeps on ai-mw, read-only, exactly like alerts.py:
  ~/triage-app/data/triage.db          one row per alert (name, host, AI severity, AI decision)
  ~/triage-app/reports/<stamp>.json    the full report: what the AI was told, and what the code changed

Nothing is invented. "Time to detect" is only shown for alerts whose facts carry an event time ("time: ...")
and is left out for replays and old test alerts (more than a day between the event and the alert).
"""
import json
import re
import sqlite3
from datetime import datetime, timedelta
from statistics import median

from alerts import REPORTS_DIR, STAMP, _connect

DAYS = 14             # the per-day chart and the AI quality numbers
NOISY_DAYS = 7        # "which alarms fire most"
REPLAY_MINUTES = 24 * 60   # more than a day between event and alert = a replay or an old test alert
EVENT_TIME = re.compile(r"^time: (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", re.MULTILINE)


def _when(stamp):
    """20261219-005001 -> a datetime, or None for anything that is not a stamp."""
    try:
        return datetime.strptime(stamp, "%Y%m%d-%H%M%S")
    except (TypeError, ValueError):
        return None


def _rows(days, now):
    since = (now - timedelta(days=days)).strftime("%Y%m%d-%H%M%S")
    with _connect() as connection:
        return connection.execute(
            "SELECT stamp, alert_name, severity, decision, status FROM alerts WHERE stamp >= ? ORDER BY stamp",
            (since,)).fetchall()


def per_day(rows, now, days=DAYS):
    """One entry per day, oldest first, with the AI's severities. Days without alerts are kept (as 0)."""
    table = {}
    for offset in range(days - 1, -1, -1):
        day = (now - timedelta(days=offset)).strftime("%Y-%m-%d")
        table[day] = {"day": day, "High": 0, "Medium": 0, "Low": 0, "none": 0, "total": 0}
    for row in rows:
        moment = _when(row["stamp"])
        if moment is None:
            continue
        entry = table.get(moment.strftime("%Y-%m-%d"))
        if entry is None:
            continue
        key = row["severity"] if row["severity"] in ("High", "Medium", "Low") else "none"
        entry[key] += 1
        entry["total"] += 1
    return list(table.values())


def noisiest(rows, now, days=NOISY_DAYS, top=6):
    since = (now - timedelta(days=days)).strftime("%Y%m%d-%H%M%S")
    counts = {}
    for row in rows:
        if row["stamp"] >= since:
            name = row["alert_name"] or "unknown alert"
            counts[name] = counts.get(name, 0) + 1
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:top]
    return [{"name": name, "count": count} for name, count in ranked]


def _report(stamp):
    if not STAMP.match(stamp or ""):
        return None
    try:
        return json.loads((REPORTS_DIR / f"{stamp}.json").read_text())
    except (OSError, ValueError):
        return None


def ai_quality_and_detect(rows):
    """What the AI decided, how often the code had to correct it, and minutes from event to alert."""
    quality = {"reports": 0, "Escalate": 0, "Need more data": 0, "Close": 0, "corrected": 0,
               "ai_failed": 0, "no_playbook": 0}
    minutes_by_alarm = {}
    for row in rows:
        report = _report(row["stamp"])
        if report is None:
            continue
        status = str(report.get("status", ""))
        if status.startswith("AI failed"):
            quality["ai_failed"] += 1
            continue
        if status.startswith("no playbook"):
            quality["no_playbook"] += 1
            continue
        ai = report.get("ai") or {}
        quality["reports"] += 1
        if ai.get("decision") in ("Escalate", "Need more data", "Close"):
            quality[ai["decision"]] += 1
        if report.get("safety_changes"):
            quality["corrected"] += 1
        match = EVENT_TIME.search(str(report.get("facts_sent_to_ai", "")))
        received = _when(row["stamp"])
        if match and received:
            event = datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S")
            minutes = (received - event).total_seconds() / 60
            if 0 <= minutes <= REPLAY_MINUTES:
                minutes_by_alarm.setdefault(row["alert_name"] or "unknown alert", []).append(minutes)
    quality["corrected_pct"] = round(quality["corrected"] / quality["reports"] * 100) if quality["reports"] else None
    detect = [{"name": name, "alerts": len(values), "median": round(median(values), 1),
               "slowest": round(max(values), 1)} for name, values in minutes_by_alarm.items()]
    detect.sort(key=lambda item: -item["median"])
    every = [m for values in minutes_by_alarm.values() for m in values]
    overall = {"alerts": len(every), "median": round(median(every), 1) if every else None,
               "slowest": round(max(every), 1) if every else None}
    return quality, detect, overall


def get_stats(now=None):
    now = now or datetime.now()
    try:
        rows = _rows(DAYS, now)
        quality, detect, overall = ai_quality_and_detect(rows)
        return {"days": DAYS, "noisy_days": NOISY_DAYS, "per_day": per_day(rows, now),
                "noisiest": noisiest(rows, now), "ai_quality": quality,
                "time_to_detect": detect, "time_to_detect_overall": overall, "problem": None}
    except (RuntimeError, sqlite3.Error) as problem:
        return {"problem": str(problem)}
