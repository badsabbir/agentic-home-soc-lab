"""MITRE ATT&CK page (2026-12-12): the lab's detection coverage as the classic ATT&CK matrix.

ONE source of truth: tests/attack-navigator-layer.json in the repo (the same file you open in MITRE's
ATT&CK Navigator). It is copied to ~/soc-console/attack-layer.json when deploying. This module only
READS it and checks it strictly, so a broken file shows a clear message instead of a wrong picture.
"""
import json
import re
from pathlib import Path

FILE = Path(__file__).parent / "attack-layer.json"
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
STATUSES = ("caught", "seen", "could not run", "not tested")
# The 14 Enterprise ATT&CK tactics, left to right in the order of an attack
TACTICS = [("reconnaissance", "Reconnaissance"), ("resource-development", "Resource Development"),
           ("initial-access", "Initial Access"), ("execution", "Execution"), ("persistence", "Persistence"),
           ("privilege-escalation", "Privilege Escalation"), ("defense-evasion", "Defense Evasion"),
           ("credential-access", "Credential Access"), ("discovery", "Discovery"),
           ("lateral-movement", "Lateral Movement"), ("collection", "Collection"),
           ("command-and-control", "Command and Control"), ("exfiltration", "Exfiltration"),
           ("impact", "Impact")]
KNOWN = {key for key, _ in TACTICS}


def _meta(technique, name):
    for item in technique.get("metadata", []) or []:
        if item.get("name") == name:
            return str(item.get("value", ""))
    return ""


def load():
    """The matrix for the page, or {"error": ...} in plain words."""
    try:
        layer = json.loads(FILE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"error": "attack-layer.json is missing on ai-mw - copy tests/attack-navigator-layer.json there"}
    except (OSError, ValueError) as problem:
        return {"error": f"attack-layer.json could not be read: {problem}"}
    columns = {key: [] for key, _ in TACTICS}
    counts = {s: 0 for s in STATUSES}
    for t in layer.get("techniques", []):
        tid = str(t.get("techniqueID", ""))
        column = t.get("tactic") or _meta(t, "column")
        status = _meta(t, "status")
        if not TECHNIQUE.match(tid) or column not in KNOWN or status not in STATUSES:
            return {"error": f"attack-layer.json: technique {tid or '?'} has a bad id, tactic or status"}
        path = tid.replace(".", "/")
        columns[column].append({"id": tid, "name": _meta(t, "name")[:90] or tid, "status": status,
                                "note": str(t.get("comment", ""))[:400],
                                "link": f"https://attack.mitre.org/techniques/{path}/"})
        counts[status] += 1
    order = {s: i for i, s in enumerate(STATUSES)}
    for items in columns.values():
        items.sort(key=lambda x: (order[x["status"]], x["id"]))
    return {"name": str(layer.get("name", ""))[:100], "description": str(layer.get("description", ""))[:300],
            "tactics": [{"key": k, "name": n, "techniques": columns[k]} for k, n in TACTICS],
            "counts": counts}


# ------------------------------------------------------------------ live layer (automatic)
# Two automatic signals, kept SEPARATE from the tested colours on purpose: an alarm that fired does not
# prove coverage, and a quiet week does not mean a blind spot.
#   fired = alarms whose AI report named the technique (triage reports, last 7 days)
#   seen  = Sysmon events tagged with the technique by the Sysmon config (Splunk, last 7 days)
import threading
import time
from datetime import datetime, timedelta

LIVE_DAYS = 7
LIVE_CACHE_SECONDS = 120
ANY_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
_live = {"time": 0.0, "data": None}
_live_lock = threading.Lock()


def _fired():
    """{technique: number of alarms} from the AI reports of the last LIVE_DAYS days."""
    import alerts                      # read-only triage database, same as the Alerts page
    since = (datetime.now() - timedelta(days=LIVE_DAYS)).strftime("%Y%m%d-%H%M%S")
    counts = {}
    with alerts._connect() as connection:
        stamps = [r["stamp"] for r in connection.execute(
            "SELECT stamp FROM alerts WHERE stamp >= ? ORDER BY stamp DESC LIMIT 500", (since,))]
    for stamp in stamps:
        if not alerts.STAMP.match(stamp):
            continue
        try:
            report = json.loads((alerts.REPORTS_DIR / f"{stamp}.json").read_text())
        except (OSError, ValueError):
            continue
        ids = set()
        for item in (report.get("ai") or {}).get("mitre") or []:
            ids.update(ANY_ID.findall(str(item)))
        for tid in ids:
            counts[tid] = counts.get(tid, 0) + 1
    return counts


def _seen():
    """{technique: number of Sysmon events} from the Sysmon config's technique tags (Splunk)."""
    from status import splunk_search
    rows = splunk_search(
        f'search index=sysmon earliest=-{LIVE_DAYS}d RuleName="*technique_id=*"'
        ' | rex field=RuleName "technique_id=(?<tid>T\\d{4}(?:\\.\\d{3})?)"'
        " | stats count by tid", timeout=40)
    return {r["tid"]: int(r.get("count", 0) or 0) for r in rows if ANY_ID.fullmatch(r.get("tid", ""))}


def _family(tid):
    return tid.split(".")[0]


def live(force=False):
    """Badges per technique on the map, plus techniques seen lately that are NOT on the map."""
    with _live_lock:
        if not force and _live["data"] and time.time() - _live["time"] < LIVE_CACHE_SECONDS:
            return _live["data"]
        problems = []
        try:
            fired = _fired()
        except Exception as problem:                     # a broken source must not break the page
            fired, _ = {}, problems.append(f"alarms: {problem}")
        try:
            seen = _seen()
        except Exception as problem:
            seen, _ = {}, problems.append(f"Sysmon tags: {problem}")
        layer = load()
        on_map = set()
        if "error" not in layer:
            for tac in layer["tactics"]:
                for t in tac["techniques"]:
                    on_map.add(t["id"])

        def related(a, b):
            """Parent and its own sub-technique only (T1087 <-> T1087.001). Siblings such as
            T1059.001 (PowerShell) and T1059.003 (cmd) are different things and never count."""
            return a != b and ("." not in a or "." not in b) and _family(a) == _family(b)

        def total(source, tid):
            exact = source.get(tid, 0)
            family = sum(n for k, n in source.items() if related(k, tid))
            return exact, family

        badges = {}
        for tid in on_map:
            fe, ff = total(fired, tid)
            se, sf = total(seen, tid)
            if fe or ff or se or sf:
                badges[tid] = {"fired": fe, "fired_family": ff, "seen": se, "seen_family": sf}
        new = []
        for tid in sorted(set(fired) | set(seen)):
            if tid in on_map or any(related(tid, m) for m in on_map):
                continue
            new.append({"id": tid, "fired": fired.get(tid, 0), "seen": seen.get(tid, 0),
                        "link": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"})
        data = {"days": LIVE_DAYS, "checked_at": datetime.now().strftime("%H:%M:%S"),
                "badges": badges, "not_on_map": new, "problems": problems}
        _live.update(time=time.time(), data=data)
        return data
