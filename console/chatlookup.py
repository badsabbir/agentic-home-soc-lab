"""Phase 7: "look up the real answer first, then let the AI explain it."

When a chat question names a lab machine ("what happened on win-target in the last hour?"), the CODE
runs a few fixed, read-only Splunk searches about that machine and that time window, and adds the
results to the lab facts. The AI never writes a search itself: the searches below are fixed, only the
machine (from lab.json) and the number of minutes are filled in, so a question can never turn into
an unexpected search.

What a search returns (program names, IPs) can contain text an attacker chose, so it is shortened and
handed to the AI as DATA, under the same LAB FACTS rules as everything else.
"""
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import lab
from alerts import _connect as triage_db      # read-only
from overview import SYSMON_NAMES
from status import splunk_search

DEFAULT_MINUTES = 60
MAX_MINUTES = 7 * 24 * 60
UNITS = {"m": 1, "min": 1, "mins": 1, "minute": 1, "minutes": 1,
         "h": 60, "hr": 60, "hrs": 60, "hour": 60, "hours": 60,
         "d": 1440, "day": 1440, "days": 1440}
WINDOW = re.compile(r"\b(\d{1,4})\s*(minutes|minute|mins|min|m|hours|hour|hrs|hr|h|days|day|d)\b", re.I)


def minutes_asked(question):
    """'last 30 minutes' -> 30, '2 hours' -> 120, 'last hour' -> 60, 'today' -> since midnight."""
    found = WINDOW.search(question)
    if found:
        minutes = int(found.group(1)) * UNITS[found.group(2).lower()]
    elif re.search(r"\b(last|past)\s+day\b|\b24\s*h", question, re.I):
        minutes = 1440
    elif re.search(r"\btoday\b", question, re.I):
        midnight = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        minutes = int((datetime.now() - midnight).total_seconds() // 60) + 1
    elif re.search(r"\b(last|past)\s+week\b", question, re.I):
        minutes = MAX_MINUTES
    else:
        minutes = DEFAULT_MINUTES
    return max(1, min(minutes, MAX_MINUTES))


def machines_named(question):
    """Lab machines whose name (or Splunk host name) appears in the question as a whole word."""
    found = []
    for m in lab.LAB["machines"].values():
        for word in {m["name"], m["logs_as"] or m["name"], m["id"]}:
            if re.search(r"(?<![\w-])" + re.escape(word) + r"(?![\w-])", question, re.I):
                found.append(m)
                break
    return found[:2]


def _short(value, size=100):
    value = str(value or "").replace("\n", " ").strip()
    return value if len(value) <= size else value[:size] + "..."


def _searches(host, minutes):
    base = f"host={host} earliest=-{minutes}m"
    return {
        "kinds": f"search (index=sysmon OR index=wineventlog) {base}"
                 " | stats count by index, EventCode | sort - count | head 10",
        "programs": f"search index=sysmon EventCode=1 {base} | stats count by Image | sort - count | head 8",
        "network": f"search index=sysmon EventCode=3 {base}"
                   " | stats count by DestinationIp, DestinationPort | sort - count | head 8",
    }


def _run(query):
    try:
        return splunk_search(query, timeout=40), None
    except (RuntimeError, OSError) as problem:
        return None, str(problem)


def _network_alerts(ip, minutes):
    """Phase 8: Suricata alerts where this machine is the source OR the target - works for every
    machine, also those that send no logs of their own (kali, siem, ai-mw, case-bot)."""
    rows, problem = _run(f"search index=suricata event_type=alert (src_ip={ip} OR dest_ip={ip}) "
                         f"earliest=-{minutes}m | stats count by alert.signature, src_ip, dest_ip "
                         f"| sort - count | head 8")
    if problem:
        return "  - network alerts (Suricata): could not be read"
    if not rows:
        return "  - network alerts (Suricata): none"
    items = "; ".join(f"{_short(r.get('alert.signature'), 90)} from {r.get('src_ip')} to {r.get('dest_ip')}"
                      f" - {r.get('count')} times" for r in rows)
    return f"  - network alerts (Suricata, {ip} as source or target): {items}"


def _alerts(host, minutes):
    try:
        connection = triage_db()
        try:
            rows = connection.execute(
                "SELECT stamp, alert_name, severity, decision FROM alerts WHERE lower(host) = ? "
                "ORDER BY stamp DESC LIMIT 20", (host.lower(),)).fetchall()
        finally:
            connection.close()
    except Exception as problem:
        return None, str(problem)
    since = datetime.now().timestamp() - minutes * 60
    picked = []
    for row in rows:
        try:
            when = datetime.strptime(row["stamp"], "%Y%m%d-%H%M%S")
        except ValueError:
            continue
        if when.timestamp() >= since:
            picked.append(f"{when:%Y-%m-%d %H:%M} {_short(row['alert_name'], 80)} "
                          f"(AI: {row['severity'] or '?'} / {row['decision'] or 'not triaged yet'})")
    return picked, None


def lookup(question):
    """Extra LAB FACTS for this question, or None when it names no lab machine."""
    machines = machines_named(question)
    if not machines:
        return None
    minutes = minutes_asked(question)
    span = f"the last {minutes} minutes" if minutes < 120 else f"the last {minutes // 60} hours"
    lines = [f"LOOKED UP FOR THIS QUESTION (Splunk + alert database, {span}):"]
    for m in machines:
        host = m["logs_as"]
        if not host:
            lines.append(f"* {m['name']} ({m['ip']}): does not send its own logs to Splunk, so there are no "
                         f"program or Windows events for it. Its status is in the system checks above.")
            lines.append(_network_alerts(m["ip"], minutes))
            continue
        searches = _searches(host, minutes)
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = dict(zip(searches, pool.map(_run, searches.values())))
        lines.append(f"* {m['name']} ({m['ip']}):")
        rows, problem = results["kinds"]
        if problem:
            lines.append(f"  - Splunk could not be asked: {_short(problem)}. Do not guess the activity.")
            continue
        if not rows:
            lines.append("  - NO events at all in this window (silent machine - worth checking).")
        else:
            kinds = ", ".join(
                f"{r.get('index')} {r.get('EventCode')}"
                f" ({SYSMON_NAMES.get(r.get('EventCode', ''), 'event') if r.get('index') == 'sysmon' else 'Windows event'})"
                f": {r.get('count')} times" for r in rows)
            lines.append(f"  - kinds of events in this window: {kinds}")
        for name, title, fields in (("programs", "programs started (Sysmon 1)", ("Image",)),
                                    ("network", "network connections (Sysmon 3)", ("DestinationIp", "DestinationPort"))):
            rows, problem = results[name]
            if problem:
                lines.append(f"  - {title}: could not be read")
            elif rows:
                items = "; ".join((":".join(_short(r.get(f), 90) for f in fields) or "(no name)")
                                  + f" - {r.get('count')} times" for r in rows)
                lines.append(f"  - {title}: {items}")
            else:
                lines.append(f"  - {title}: none")
        lines.append(_network_alerts(m["ip"], minutes))
        picked, problem = _alerts(host, minutes)
        if problem:
            lines.append("  - alerts: the alert database could not be read")
        else:
            lines.append("  - alerts in this window: " + (" | ".join(picked) if picked else "none"))
    return "\n".join(lines)
