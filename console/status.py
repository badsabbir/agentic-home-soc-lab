"""System status checks for the SOC Console (step 2b).

Each check gives: ok (green), fail (red) or unknown (grey = the check itself could not run).
UNKNOWN IS NOT ONLINE: the overall badge is green only when EVERY check is ok.
Runs on ai-mw. Secrets come from .env and are never sent to the browser.
"""
import base64
import csv
import hashlib
import http.client
import io
import json
import os
import socket
import ssl
import subprocess
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

import lab

HERE = Path(__file__).parent
SPLUNK_HOST = lab.ip("siem")                  # all IPs come from lab.json
# Splunk's API certificate, checked from both sides on 2026-12-08 (docs/06). Pinned: no other is trusted.
SPLUNK_FINGERPRINT = "A21DC8BB7712CF2CCC8CE25318FFF3D73A288B58986694C28FC265F3D404113D"
IRIS_HOST = lab.ip("case-bot")
KALI_HOST = lab.ip("kali")
TRIAGE_HOST = lab.ip("ai-mw")
IRIS_CERT = HERE / "tls" / "iris-cert.pem"      # the same certificate the triage app trusts
CACHE_SECONDS = 20                               # never ask Splunk more often than this
_cache = {"time": 0.0, "data": None}
_lock = threading.Lock()


def result(name, state, detail):
    return {"name": name, "state": state, "detail": detail}


def splunk_search(query, timeout=20):
    """Run a search with the READ-ONLY account. Checks Splunk's certificate BEFORE sending the password."""
    user = os.environ.get("SPLUNK_USER", "")
    password = os.environ.get("SPLUNK_PASSWORD", "")
    if not user or not password:
        raise RuntimeError("no Splunk account in .env")
    # Splunk's certificate is self-signed, so instead of the normal check we PIN it:
    # compare its fingerprint with the one we wrote down. Any other certificate = stop.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(SPLUNK_HOST, 8089, context=context, timeout=timeout)
    try:
        conn.connect()
        fingerprint = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest().upper()
        if fingerprint != SPLUNK_FINGERPRINT:
            raise RuntimeError("Splunk's certificate CHANGED - not trusting it")
        body = urllib.parse.urlencode({"search": query, "output_mode": "csv"})
        auth = base64.b64encode(f"{user}:{password}".encode()).decode()
        conn.request("POST", "/services/search/jobs/export", body,
                     {"Authorization": f"Basic {auth}", "Content-Type": "application/x-www-form-urlencoded"})
        reply = conn.getresponse()
        text = reply.read().decode(errors="replace")
        if reply.status == 401:
            raise RuntimeError("Splunk refused the read-only account")
        if reply.status != 200:
            raise RuntimeError(f"Splunk answered HTTP {reply.status}")
        return list(csv.DictReader(io.StringIO(text)))
    finally:
        conn.close()


def check_splunk_and_logs():
    """One search answers two questions: does Splunk work, and do win-target's logs arrive?"""
    try:
        rows = splunk_search(f"search (index=sysmon OR index=wineventlog) host={lab.machine('win-target')['logs_as']} earliest=-10m"
                             " | stats count by index")
    except RuntimeError as problem:
        return [result("Splunk", "fail", str(problem)),
                result("win-target logs", "unknown", "cannot tell: Splunk did not answer")]
    except OSError:
        return [result("Splunk", "fail", "no answer on port 8089"),
                result("win-target logs", "unknown", "cannot tell: Splunk did not answer")]
    counts = {"sysmon": 0, "wineventlog": 0}
    for row in rows:
        if row.get("index") in counts:
            counts[row["index"]] = int(row.get("count") or 0)
    detail = f"last 10 min: sysmon {counts['sysmon']}, wineventlog {counts['wineventlog']}"
    logs = result("win-target logs", "ok", detail) if counts["sysmon"] > 0 else \
        result("win-target logs", "fail", "no sysmon events in 10 min - forwarder problem? " + detail)
    return [result("Splunk", "ok", "answers (read-only account, pinned certificate)"), logs]


def check_triage_and_ai():
    try:
        conn = http.client.HTTPConnection(TRIAGE_HOST, 8000, timeout=5)
        conn.request("GET", "/health")
        health = json.loads(conn.getresponse().read())
        conn.close()
    except (OSError, ValueError):
        return [result("Triage app", "fail", "no answer from /health"),
                result("Local AI", "unknown", "cannot tell: the triage app did not answer")]
    triage = result("Triage app", "ok", f"{health.get('queued', '?')} alert(s) waiting") \
        if health.get("app") == "ok" else result("Triage app", "fail", f"app={health.get('app')}")
    ai = result("Local AI", "ok", ", ".join(health.get("models") or [])) \
        if health.get("ollama") == "ok" else result("Local AI", "fail", f"ollama={health.get('ollama')}")
    return [triage, ai]


def check_iris():
    if not IRIS_CERT.exists():
        return [result("DFIR-IRIS", "unknown", "no tls/iris-cert.pem on ai-mw")]
    try:
        context = ssl.create_default_context(cafile=str(IRIS_CERT))    # trust only IRIS's certificate
        conn = http.client.HTTPSConnection(IRIS_HOST, 443, context=context, timeout=5)
        conn.request("GET", "/login")
        status = conn.getresponse().status
        conn.close()
    except ssl.SSLError:
        return [result("DFIR-IRIS", "fail", "certificate check FAILED - not trusting it")]
    except OSError:
        return [result("DFIR-IRIS", "fail", "no answer on port 443")]
    if status in (200, 302, 308):
        return [result("DFIR-IRIS", "ok", f"answers (HTTP {status}, certificate checked)")]
    return [result("DFIR-IRIS", "fail", f"answered HTTP {status}")]


def check_bot():
    """Ask case-bot whether the Discord bot is running, over the restricted SSH key.
    That key is only allowed to run `systemctl is-active soc-bot` and nothing else."""
    key = str(HERE / "tls" / "bot-check-key")
    hosts = str(HERE / "tls" / "known_hosts")
    try:
        answer = subprocess.run(
            ["ssh", "-i", key,
             "-o", "IdentitiesOnly=yes",
             "-o", "BatchMode=yes",
             "-o", "UserKnownHostsFile=" + hosts,
             "-o", "StrictHostKeyChecking=yes",
             "-o", "ConnectTimeout=10",
             "-F", "/dev/null",
             "sabbir@" + IRIS_HOST],
            capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        return [result("Discord bot", "unknown", "case-bot did not answer within 15 s")]
    except OSError as problem:
        return [result("Discord bot", "unknown", f"could not run ssh: {problem}")]

    state = answer.stdout.strip()
    if answer.returncode == 0 and state == "active":
        return [result("Discord bot", "ok", "running on case-bot (systemctl is-active)")]
    if state in ("inactive", "failed", "activating", "deactivating"):
        return [result("Discord bot", "fail", f"soc-bot service is {state}")]
    detail = (answer.stderr.strip() or state or "no answer")[:120]
    return [result("Discord bot", "unknown", f"check did not work: {detail}")]


def check_kali():
    """Is the kali VM up? A plain knock on a port - no login, no password, nothing sent.
    Caldera is reported but does not make the lab 'not online': it is started only when it is needed."""
    try:
        socket.create_connection((KALI_HOST, 22), timeout=5).close()
    except OSError:
        return [result("kali", "fail", "no answer on port 22 - VM off?")]
    try:
        socket.create_connection((KALI_HOST, 8888), timeout=5).close()
    except OSError:
        return [result("kali", "ok", "VM up (Caldera not running)")]
    return [result("kali", "ok", "VM up, Caldera listening on 8888")]


def check_detections():
    """Are all Splunk alarms still running? (Detection health page, same 2-minute memory.)"""
    import health      # here, not at the top: health imports this module
    try:
        state, detail = health.status_light()
    except Exception as trouble:       # a bug here must show as unknown, never hide the other checks
        return [result("Detections", "unknown", f"cannot tell: {trouble}")]
    return [result("Detections", state, detail)]


def get_status(force=False):
    """Run all checks at the same time; reuse the last answer if it is younger than CACHE_SECONDS."""
    with _lock:
        if not force and _cache["data"] and time.time() - _cache["time"] < CACHE_SECONDS:
            return _cache["data"]
        if force and _cache["data"] and time.time() - _cache["time"] < 5:
            return _cache["data"]                      # "Check now" spam protection: 5 s minimum
        checks = [check_splunk_and_logs, check_triage_and_ai, check_iris, check_bot, check_kali]
        with ThreadPoolExecutor(max_workers=len(checks)) as pool:
            results = [r for group in pool.map(lambda check: check(), checks) for r in group]
        # After the others, not beside them: the read-only account may run 3 searches at a time and the
        # Overview uses 2, so the status bar keeps to ONE at a time. Usually answered from the 2-minute memory.
        results += check_detections()
        online = all(r["state"] == "ok" for r in results)
        data = {"overall": "online" if online else "not online",
                "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "checks": results}
        _cache.update(time=time.time(), data=data)
        return data
