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
