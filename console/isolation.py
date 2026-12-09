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

HERE = Path(__file__).parent
CASE_BOT = "sabbir@192.168.50.40"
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
        data = {"decisions": decisions, "counts": counts if decisions is not None else None,
                "problem": problem, "read_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
        _cache.update(time=time.time(), data=data)
        return data
