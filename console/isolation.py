"""What the analyst decided in Discord (step 4b).

The Discord bot keeps its own small database on case-bot: for each IRIS alert, whether it was
dismissed, isolated, released, or whether isolating failed. The console shows that next to each alert.

Reaching it uses the same pattern as the bot's health check: a key of its own that case-bot will only
ever accept for ONE fixed command, only from ai-mw. The command prints a few columns and nothing else,
so a stolen key cannot read the bot's token, its messages, or any other file.

This is the LAST DECISION RECORDED, not a live reading of the host. A host could have been put back by
hand afterwards. The page says so rather than pretending otherwise.
"""
import csv
import io
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

import lab

HERE = Path(__file__).parent
CASE_BOT = "sabbir@" + lab.ip("case-bot")      # IP from lab.json
CACHE_SECONDS = 30
_cache = {"time": 0.0, "data": None}
_lock = threading.Lock()

SSH = ["ssh", "-i", str(HERE / "tls" / "bot-decisions-key"),
       "-o", "IdentitiesOnly=yes",
       "-o", "BatchMode=yes",
       "-o", "UserKnownHostsFile=" + str(HERE / "tls" / "known_hosts"),
       "-o", "StrictHostKeyChecking=yes",
       "-o", "ConnectTimeout=10",
       "-F", "/dev/null", CASE_BOT]


def _read():
    try:
        answer = subprocess.run(SSH, capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        return None, "case-bot did not answer within 20 s"
    except OSError as problem:
        return None, f"could not run ssh: {problem}"
    if answer.returncode != 0:
        return None, (answer.stderr.strip() or "ssh failed")[:140]

    decisions = {}
    for row in csv.reader(io.StringIO(answer.stdout)):
        if len(row) < 4 or not row[0].strip().isdigit():
            continue
        decisions[int(row[0])] = {"decision": row[1].strip() or None,
                                  "by": row[2].strip() or None,
                                  "at": row[3].strip() or None}
    return decisions, None


# Which decisions change whether a host is cut off. "dismissed" does not, so it is ignored here.
HOST_STATES = {"isolating": "isolating", "isolated": "isolated",
               "isolation failed": "failed", "released": "released"}


def _host_states(decisions):
    """For each host, the LATEST isolate/release decision the bot recorded for any of its alerts.

    The bot stores decisions per IRIS alert number; the triage app's database says which host each
    IRIS alert was about. Read-only, like everywhere else in the console. Returns (hosts, problem)."""
    if not decisions:
        return {}, None
    try:
        from alerts import _connect               # the same read-only connection as the Alerts page
        connection = _connect()
        try:
            rows = connection.execute("SELECT iris_alert_id, host FROM alerts "
                                      "WHERE iris_alert_id IS NOT NULL AND host IS NOT NULL").fetchall()
        finally:
            connection.close()
    except Exception as problem:                  # no database -> say so, never guess a host
        return None, f"could not read the triage database: {problem}"[:140]

    hosts = {}
    for row in rows:
        try:
            item = decisions.get(int(row["iris_alert_id"]))
        except (TypeError, ValueError):
            continue
        if not item or not item["decision"]:
            continue
        state = HOST_STATES.get(item["decision"].lower())
        if not state:
            continue
        name = str(row["host"]).strip().lower()
        at = item["at"] or ""
        if name not in hosts or at > hosts[name]["at"]:       # "YYYY-MM-DD HH:MM:SS" sorts as text
            hosts[name] = {"state": state, "by": item["by"], "at": at,
                           "iris_id": int(row["iris_alert_id"])}
    return hosts, None


def get_decisions(force=False):
    with _lock:
        if not force and _cache["data"] and time.time() - _cache["time"] < CACHE_SECONDS:
            return _cache["data"]
        decisions, problem = _read()
        counts = {"isolated": 0, "released": 0, "dismissed": 0, "failed": 0}
        for item in (decisions or {}).values():
            word = (item["decision"] or "").lower()
            if word == "isolated":
                counts["isolated"] += 1
            elif word == "released":
                counts["released"] += 1
            elif word == "dismissed":
                counts["dismissed"] += 1
            elif "fail" in word:
                counts["failed"] += 1
        hosts, host_problem = _host_states(decisions) if decisions is not None else (None, None)
        data = {"decisions": decisions, "counts": counts if decisions is not None else None,
                "hosts": hosts, "problem": problem or host_problem,
                "read_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
        _cache.update(time=time.time(), data=data)
        return data
