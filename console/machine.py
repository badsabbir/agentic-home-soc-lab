"""Live details for ONE lab machine - what the card on the Overview map shows when you click it.

The fixed facts (name, IP, role, ...) come from lab.json. Everything else is asked fresh:
  - does it answer at its IP right now (a knock on port 22, nothing sent)
  - the WATCHDOG: which network card (MAC address) really answers at that IP, compared with the
    one saved in lab.json. A different card = something else is using that address (or the VM's
    card was replaced). If the machine does not answer, we look whether its saved card shows up at
    another IP (= its IP probably changed). The console only WARNS - it never changes lab.json.
  - its status-bar checks, its isolation state, its logs in Splunk, its last alert.
Every part that cannot be read says so. Unknown is never shown as fine.
"""
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import lab
from alerts import _connect as triage_db      # read-only, like the Alerts page
from isolation import get_decisions
from status import get_status, splunk_search

CACHE_SECONDS = 10
_cache = {}
_lock = threading.Lock()


def _answers(ip):
    """Knock on SSH (every lab machine has it). This also makes ai-mw learn the MAC behind the IP."""
    try:
        socket.create_connection((ip, 22), timeout=2).close()
        return True
    except OSError:
        return False


def _neighbours():
    """ai-mw's own table of 'which IP is which network card' (the ARP table): {ip: mac}."""
    table = {}
    try:
        with open("/proc/net/arp") as f:
            next(f)
            for line in f:
                parts = line.split()
                # flags 0x2 = a real, complete answer; 00:00:... = nobody answered
                if len(parts) >= 4 and parts[2] == "0x2" and parts[3] != "00:00:00:00:00:00":
                    table[parts[0]] = parts[3].lower()
    except OSError:
        pass
    return table


def _own_mac(ip):
    """ai-mw is the console's own machine, so it is not in its own ARP table: read its card directly."""
    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True,
                             timeout=5).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) > 3 and parts[3].split("/")[0] == ip:
                with open(f"/sys/class/net/{parts[1]}/address") as f:
                    return f.read().strip().lower()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _watchdog(m, answers):
    saved = m["mac"]
    if m["id"] == "ai-mw":
        seen = _own_mac(m["ip"])
    else:
        seen = _neighbours().get(m["ip"]) if answers else None
    if answers:
        if not seen:
            return {"state": "unknown", "seen": None, "saved": saved or None,
                    "text": "answers, but its network card could not be read"}
        if not saved:
            return {"state": "off", "seen": seen, "saved": None,
                    "text": "no network card saved in lab.json yet - copy the one shown here to switch the check on"}
        if seen == saved:
            return {"state": "ok", "seen": seen, "saved": saved,
                    "text": "the same network card as saved - it is really this machine"}
        return {"state": "alert", "seen": seen, "saved": saved,
                "text": "a DIFFERENT network card answers at this IP. Something else may be using the "
                        "address, or this VM's card was replaced. Check before trusting it."}
    # not answering: has its saved card been seen somewhere else?
    if saved:
        moved = [ip for ip, mac in _neighbours().items() if mac == saved and ip != m["ip"]]
        if moved:
            return {"state": "moved", "seen": saved, "saved": saved, "elsewhere": moved[0],
                    "text": f"its network card was last seen at {moved[0]} - has its IP changed? "
                            f"If so, update lab.json."}
    return {"state": "unknown", "seen": None, "saved": saved or None,
            "text": "cannot check: the machine does not answer"}


def _logs(m):
    if not m["logs_as"]:
        return {"state": "none", "text": "does not send its logs to Splunk"}
    try:
        rows = splunk_search(f"search (index=sysmon OR index=wineventlog) host={m['logs_as']} earliest=-24h"
                             " | stats count, max(_time) as last")
    except (RuntimeError, OSError) as problem:
        return {"state": "unknown", "text": f"could not ask Splunk: {problem}"[:140]}
    row = rows[0] if rows else {}
    count = int(float(row.get("count") or 0))
    if not count:
        return {"state": "fail", "count": 0, "text": "no logs in Splunk in the last 24 h"}
    last = datetime.fromtimestamp(float(row["last"]))
    minutes = int((datetime.now() - last).total_seconds() // 60)
    return {"state": "ok" if minutes <= 10 else "fail", "count": count,
            "last": last.strftime("%Y-%m-%d %H:%M:%S"), "minutes_ago": minutes,
            "text": f"{count} events in 24 h, last one {minutes} min ago"}


def _last_alert(m):
    name = (m["logs_as"] or m["name"]).lower()
    try:
        connection = triage_db()
        try:
            row = connection.execute("SELECT stamp, alert_name, severity, decision FROM alerts "
                                     "WHERE lower(host) = ? ORDER BY stamp DESC LIMIT 1", (name,)).fetchone()
        finally:
            connection.close()
    except Exception as problem:
        return {"state": "unknown", "text": f"could not read the triage database: {problem}"[:140]}
    if not row:
        return {"state": "none", "text": "no alert about this machine"}
    try:
        when = datetime.strptime(row["stamp"], "%Y%m%d-%H%M%S").strftime("%Y-%m-%d %H:%M")
    except ValueError:
        when = row["stamp"]
    return {"state": "ok", "when": when, "name": row["alert_name"], "severity": row["severity"],
            "decision": row["decision"], "stamp": row["stamp"]}


def details(machine_id, force=False):
    m = lab.machine(machine_id)
    if not m:
        return None
    with _lock:
        hit = _cache.get(machine_id)
        # "Check now" may refresh, but never more than once every 5 s (spam protection, like status)
        fresh_enough = 5 if force else CACHE_SECONDS
        if hit and time.time() - hit[0] < fresh_enough:
            return hit[1]
    answers = _answers(m["ip"])
    status = get_status()
    checks = [c for c in status["checks"] if c["name"] in m["checks"]]
    iso_data = get_decisions()
    hosts = iso_data.get("hosts")
    if hosts is None:
        isolation = {"state": "unknown", "text": iso_data.get("problem") or "case-bot did not answer"}
    else:
        item = hosts.get((m["logs_as"] or m["name"]).lower())
        isolation = {"state": item["state"], "by": item["by"], "at": item["at"],
                     "iris_id": item["iris_id"]} if item else {"state": "none"}
    data = {"id": m["id"], "name": m["name"], "ip": m["ip"], "role": m["role"], "os": m["os"],
            "runs": m["runs"], "answers": answers, "watchdog": _watchdog(m, answers),
            "checks": checks, "isolation": isolation, "logs": _logs(m), "last_alert": _last_alert(m),
            "read_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    with _lock:
        _cache[machine_id] = (time.time(), data)
    return data


def all_hosts(force=False):
    """The Hosts page: every machine from lab.json, all checked at the same time."""
    ids = list(lab.LAB["machines"])
    with ThreadPoolExecutor(max_workers=len(ids)) as pool:
        machines = list(pool.map(lambda i: details(i, force), ids))
    counts = {"total": len(machines),
              "answering": sum(1 for m in machines if m["answers"]),
              "card_ok": sum(1 for m in machines if m["watchdog"]["state"] == "ok"),
              "card_alert": sum(1 for m in machines if m["watchdog"]["state"] in ("alert", "moved")),
              "isolated": sum(1 for m in machines if m["isolation"].get("state") in ("isolated", "isolating"))}
    return {"machines": machines, "counts": counts,
            "read_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
