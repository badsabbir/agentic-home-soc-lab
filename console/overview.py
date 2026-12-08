"""Overview page data for the SOC Console (step 3).

Every number comes from a real Splunk search. Nothing is invented: if a search fails, its panel says so
instead of showing a zero, because a zero and "I could not ask" mean very different things.

The read-only Splunk account may run 3 searches at a time and the status bar uses one, so these run
two at a time at most.
"""
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from status import splunk_search

CACHE_SECONDS = 60
_cache = {"time": 0.0, "data": None}
_lock = threading.Lock()

SYSMON_NAMES = {
    "1": "Process started", "2": "File time changed", "3": "Network connection",
    "4": "Sysmon state changed", "5": "Process ended", "6": "Driver loaded",
    "7": "Program file loaded", "8": "Thread created in another process",
    "9": "Raw disk read", "10": "Process opened another process", "11": "File created",
    "12": "Registry key added/deleted", "13": "Registry value set", "14": "Registry key renamed",
    "15": "File stream created", "16": "Sysmon config changed", "17": "Pipe created",
    "18": "Pipe connected", "19": "WMI filter", "20": "WMI consumer", "21": "WMI binding",
    "22": "DNS lookup", "23": "File deleted", "24": "Clipboard changed",
    "25": "Process tampering", "26": "File delete detected", "255": "Sysmon error",
}

# The four groups shown in the small grid, and which Sysmon events belong to each.
MIX_GROUPS = [("Process activity", {"1", "5", "8", "10", "25"}),
              ("Network and DNS", {"3", "22"}),
              ("File and registry", {"2", "11", "12", "13", "14", "15", "23", "26"}),
              ("Loading and other", None)]


def _number(value):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def _clock(stamp):
    """Splunk sends 2026-12-08T23:12:34.000+01:00 - keep the clock part only."""
    return stamp[11:16] if len(stamp) >= 16 else stamp


def volume_48h():
    """One search answers three things: the hourly wave, today's total and yesterday's total."""
    rows = splunk_search("search (index=sysmon OR index=wineventlog) earliest=-48h"
                         " | timechart span=1h count by index", timeout=45)
    hours = []
    for row in rows:
        sysmon = _number(row.get("sysmon"))
        wineventlog = _number(row.get("wineventlog"))
        hours.append({"hour": _clock(row.get("_time", "")), "sysmon": sysmon,
                      "wineventlog": wineventlog, "total": sysmon + wineventlog})
    last24, before = hours[-24:], hours[:-24]
    totals = {"sysmon": sum(h["sysmon"] for h in last24),
              "wineventlog": sum(h["wineventlog"] for h in last24)}
    totals["all"] = totals["sysmon"] + totals["wineventlog"]
    previous = sum(h["total"] for h in before)
    change = round((totals["all"] - previous) / previous * 100) if previous else None
    return {"per_hour": last24, "totals": totals, "previous": previous, "change_pct": change}


def per_minute():
    """The last hour, minute by minute: the live rate line and the speed dial."""
    rows = splunk_search("search (index=sysmon OR index=wineventlog) earliest=-60m"
                         " | timechart span=1m count", timeout=45)
    points = [{"at": _clock(row.get("_time", "")), "count": _number(row.get("count"))} for row in rows]
    recent = [p["count"] for p in points[-5:]] or [0]
    return {"points": points,
            "rate_now": round(sum(recent) / len(recent)),
            "rate_peak": max([p["count"] for p in points] or [0])}


def top_event_codes():
    rows = splunk_search("search index=sysmon earliest=-24h | stats count by EventCode"
                         " | sort -count | head 12", timeout=45)
    return [{"code": row.get("EventCode", "?"),
             "label": SYSMON_NAMES.get(row.get("EventCode", ""), "Other event"),
             "count": _number(row.get("count"))} for row in rows]


def event_mix(codes):
    """Sort the event codes we already have into four buckets - no extra search needed."""
    if codes is None:
        return None
    buckets = []
    claimed = set()
    for label, members in MIX_GROUPS:
        if members is None:
            total = sum(c["count"] for c in codes if c["code"] not in claimed)
        else:
            total = sum(c["count"] for c in codes if c["code"] in members)
            claimed |= members
        buckets.append({"label": label, "count": total})
    return buckets


def top_hosts():
    rows = splunk_search("search (index=sysmon OR index=wineventlog) earliest=-24h | stats count by host"
                         " | sort -count | head 6", timeout=45)
    return [{"host": row.get("host", "?"), "count": _number(row.get("count"))} for row in rows]


def recent_events():
    rows = splunk_search("search index=sysmon earliest=-60m | head 14"
                         " | table _time host EventCode Image", timeout=45)
    events = []
    for row in rows:
        code = row.get("EventCode", "?")
        events.append({"time": _clock(row.get("_time", "")), "host": row.get("host", "?"),
                       "code": code, "label": SYSMON_NAMES.get(code, "Other event"),
                       "detail": (row.get("Image") or "").strip()})
    return events


def get_overview(force=False):
    """Run the five searches (two at a time) and keep the answer for a minute."""
    with _lock:
        if not force and _cache["data"] and time.time() - _cache["time"] < CACHE_SECONDS:
            return _cache["data"]
        if force and _cache["data"] and time.time() - _cache["time"] < 10:
            return _cache["data"]

        jobs = {"volume": volume_48h, "minute": per_minute, "codes": top_event_codes,
                "hosts": top_hosts, "recent": recent_events}
        answers, problems = {}, []

        def run(item):
            name, job = item
            try:
                return name, job(), None
            except Exception as problem:            # one broken panel must not break the page
                return name, None, f"{name}: {problem}"

        with ThreadPoolExecutor(max_workers=2) as pool:
            for name, value, problem in pool.map(run, jobs.items()):
                answers[name] = value
                if problem:
                    problems.append(problem)

        volume = answers.get("volume") or {}
        minute = answers.get("minute") or {}
        codes = answers.get("codes")
        data = {"generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "totals": volume.get("totals"), "previous": volume.get("previous"),
                "change_pct": volume.get("change_pct"), "per_hour": volume.get("per_hour"),
                "per_minute": minute.get("points"), "rate_now": minute.get("rate_now"),
                "rate_peak": minute.get("rate_peak"),
                "top_codes": codes, "event_mix": event_mix(codes),
                "top_hosts": answers.get("hosts"), "recent": answers.get("recent"),
                "problems": problems}
        _cache.update(time=time.time(), data=data)
        return data
