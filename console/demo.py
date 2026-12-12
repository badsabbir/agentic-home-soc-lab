"""Demo button (2026-12-12): launch a simulated attack on a lab machine from the console.

This is the ONE part of the console that can attack, so it is fenced in on every side:
  - Admin only: every call needs the Admin panel unlocked (password typed again, 30 min idle lock).
  - Targets come only from lab.json (machines with a "demo" block). Plans come only from
    demo-plans.json. The browser sends an id; anything not on those lists is refused here.
  - The agent is switched on/off over SSH with a key that win-target accepts for ONE script only
    (C:\\SocLab\\demo-agent.ps1), only from ai-mw, and that script accepts only start/stop/status.
  - The Caldera red key stays in .env (CALDERA_API_KEY) and is never sent to the browser.
  - Every action is written to the console history (admin.record).
  - Stop always works: it ends every running operation this console started, then switches the agent off.
    Windows also switches the agent off by itself after 2 hours (scheduled task time limit).
Honest limit: Caldera speaks plain HTTP on the lab network, so the red key travels unencrypted
between ai-mw and kali. Acceptable on this private lab network only.
"""
import json
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import lab

HERE = Path(__file__).parent
PLANS_FILE = HERE / "demo-plans.json"
KEY_FILE = HERE / "tls" / "demo-agent-key"
KNOWN_HOSTS = HERE / "tls" / "known_hosts"
CALDERA = "http://" + lab.ip("kali") + ":8888"
OPERATION_PREFIX = "SOC Console demo"          # how Stop recognises the operations it started
WORDS = ("start", "stop", "status")             # the only words the gatekeeper understands
FRESH_SECONDS = 90                              # an agent seen within this is "connected"
ID = re.compile(r"^[A-Za-z0-9._-]{1,60}$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_lock = threading.Lock()
_state = {"operation": None, "target": None, "plan": None, "started": None}


# ------------------------------------------------------------------ allow-lists
def _load_plans():
    data = json.loads(PLANS_FILE.read_text())
    plans = {}
    for p in data["plans"]:
        if not ID.match(str(p.get("id", ""))) or not UUID.match(str(p.get("adversary_id", ""))):
            raise ValueError(f"demo-plans.json: bad id or adversary_id in {p.get('id')!r}")
        targets = [t for t in p.get("targets", []) if lab.demo_target(t)]
        if not targets:
            raise ValueError(f"demo-plans.json: plan {p['id']} has no valid demo target in lab.json")
        plans[p["id"]] = {"id": p["id"], "name": str(p["name"]), "adversary_id": p["adversary_id"],
                          "about": str(p.get("about", "")), "targets": targets,
                          "expect": [str(x) for x in p.get("expect", [])]}
    return plans


PLANS = _load_plans()


def targets():
    return [m for m in lab.LAB["machines"].values() if m.get("demo")]


# ------------------------------------------------------------------ the agent, over the locked key
def agent(target_id, word):
    """Send ONE allowed word to the target's gatekeeper. Returns (ok, text)."""
    m = lab.demo_target(target_id)
    if m is None or word not in WORDS:
        return False, "refused by the console (not on the allow-list)"
    command = ["ssh", "-i", str(KEY_FILE),
               "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
               "-o", "UserKnownHostsFile=" + str(KNOWN_HOSTS),
               "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10",
               "-o", "LogLevel=ERROR",                       # hides the post-quantum notice
               "-F", "/dev/null", m["demo"]["ssh_user"] + "@" + m["ip"], word]
    try:
        answer = subprocess.run(command, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return False, f"{m['name']} did not answer within 30 s"
    except OSError as problem:
        return False, f"could not run ssh: {problem}"
    text = (answer.stdout.strip() or answer.stderr.strip() or "no answer")[:160]
    return answer.returncode == 0 and not text.startswith("refused"), text


# ------------------------------------------------------------------ Caldera's remote control
def _caldera(method, path, body=None):
    key = os.environ.get("CALDERA_API_KEY", "")
    if not key:
        raise RuntimeError("CALDERA_API_KEY is not set in .env")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(CALDERA + path, data=data, method=method,
                                 headers={"KEY": key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            raw = res.read()
    except urllib.error.HTTPError as err:
        raise RuntimeError(f"Caldera answered HTTP {err.code}") from None
    except (urllib.error.URLError, OSError):
        raise RuntimeError("Caldera did not answer (is it started on kali?)") from None
    return json.loads(raw) if raw else None


def _seen_seconds(stamp):
    try:
        when = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return int(time.time() - when.timestamp())
    except (TypeError, ValueError):
        return None


def _agents_for(m):
    """Caldera agents that belong to this target: same host name and same group."""
    found = []
    for a in _caldera("GET", "/api/v2/agents") or []:
        if str(a.get("host", "")).lower() == m["name"].lower() and a.get("group") == m["demo"]["group"]:
            age = _seen_seconds(a.get("last_seen"))
            found.append({"paw": str(a.get("paw", ""))[:20], "seen_ago": age,
                          "connected": age is not None and age <= FRESH_SECONDS})
    # Caldera registers every new start as a NEW agent and keeps the old ones, so show the freshest first
    found.sort(key=lambda a: a["seen_ago"] if a["seen_ago"] is not None else 10**9)
    return found


def _pick(path, name):
    for item in _caldera("GET", path) or []:
        if str(item.get("name", "")).lower() == name:
            return item.get("id")
    raise RuntimeError(f"Caldera has no '{name}' in {path}")


LINK_STATUS = {0: "done", 1: "failed", 124: "timed out", -2: "skipped", -3: "running",
               -4: "untrusted agent", -5: "hidden"}


def _operation(op_id):
    op = _caldera("GET", f"/api/v2/operations/{op_id}")
    steps = []
    for link in op.get("chain", []) or []:
        ability = link.get("ability") or {}
        steps.append({"name": str(ability.get("name", "?"))[:60],
                      "technique": str(ability.get("technique_id", ""))[:12],
                      "status": LINK_STATUS.get(link.get("status"), str(link.get("status"))),
                      "finished": str(link.get("finish") or "")[:19]})
    return {"id": op_id, "state": str(op.get("state", "?")), "steps": steps}


# ------------------------------------------------------------------ what the card asks for
def overview():
    out = {"targets": [], "plans": list(PLANS.values()), "caldera": "ok", "operation": None}
    for m in targets():
        ok, text = agent(m["id"], "status")
        entry = {"id": m["id"], "name": m["name"], "ip": m["ip"], "gatekeeper": text,
                 "gatekeeper_ok": ok, "agents": []}
        try:
            entry["agents"] = _agents_for(m)
        except RuntimeError as problem:
            out["caldera"] = str(problem)
        out["targets"].append(entry)
    with _lock:
        op_id, started = _state["operation"], _state["started"]
        target, plan = _state["target"], _state["plan"]
    if op_id:
        try:
            out["operation"] = _operation(op_id)
            out["operation"].update({"target": target, "plan": plan, "started": started})
        except RuntimeError as problem:
            out["operation"] = {"id": op_id, "state": "unknown", "error": str(problem), "steps": []}
    return out


def start_agent(target_id):
    if lab.demo_target(target_id) is None:
        return {"ok": False, "message": "That machine is not a demo target."}
    ok, text = agent(target_id, "start")
    return {"ok": ok, "message": text}


def run_plan(target_id, plan_id):
    m, plan = lab.demo_target(target_id), PLANS.get(plan_id)
    if m is None or plan is None or target_id not in plan["targets"]:
        return {"ok": False, "message": "That plan is not allowed on that machine."}
    with _lock:
        if _state["operation"]:
            try:
                if _operation(_state["operation"])["state"] in ("running", "paused"):
                    return {"ok": False, "message": "A demo is already running. Stop it first."}
            except RuntimeError:
                pass
    try:
        if not any(a["connected"] for a in _agents_for(m)):
            return {"ok": False, "message": "No agent connected yet. Deploy the agent and wait ~30 s."}
        body = {"name": f"{OPERATION_PREFIX} - {plan['name']} on {m['name']} "
                        f"{datetime.now().strftime('%Y-%m-%d %H:%M')}",
                "adversary": {"adversary_id": plan["adversary_id"]},
                "planner": {"id": _pick("/api/v2/planners", "atomic")},
                "source": {"id": _pick("/api/v2/sources", "basic")},
                "group": m["demo"]["group"], "auto_close": True, "state": "running"}
        op = _caldera("POST", "/api/v2/operations", body)
    except RuntimeError as problem:
        return {"ok": False, "message": str(problem)}
    op_id = str(op.get("id", ""))
    if not UUID.match(op_id):
        return {"ok": False, "message": "Caldera did not return an operation id."}
    with _lock:
        _state.update({"operation": op_id, "target": target_id, "plan": plan_id,
                       "started": datetime.now().strftime("%H:%M:%S")})
    return {"ok": True, "message": f"{plan['name']} started on {m['name']}.", "operation": op_id}


def stop_all():
    """End every running operation this console started, then switch every demo agent off."""
    notes = []
    try:
        ended = 0
        for op in _caldera("GET", "/api/v2/operations") or []:
            if str(op.get("name", "")).startswith(OPERATION_PREFIX) and op.get("state") in ("running", "paused"):
                _caldera("PATCH", f"/api/v2/operations/{op['id']}", {"state": "finished"})
                ended += 1
        notes.append(f"{ended} operation(s) ended in Caldera")
    except RuntimeError as problem:
        notes.append(f"Caldera: {problem}")
    all_off = True
    for m in targets():
        ok, text = agent(m["id"], "stop")
        all_off = all_off and ok
        notes.append(f"{m['name']}: {text}")
    with _lock:
        _state.update({"operation": None, "target": None, "plan": None, "started": None})
    return {"ok": all_off, "message": "; ".join(notes)}
