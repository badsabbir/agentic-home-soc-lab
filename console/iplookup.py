"""IP lookup for the SOC Console (step 5).

The console does NOT talk to AbuseIPDB or VirusTotal itself. It asks the triage app, which already
owns those keys, caches every answer for 24 hours and refuses to send private lab addresses outside.
One tool holding the outside keys means one place to audit.

The triage app's lookup token is read from the console's own .env and stays on ai-mw: it is never
put in a page, a link or an error message.
"""
import http.client
import ipaddress
import json
import os
import threading
import time
import urllib.parse
from datetime import datetime

import lab
from alerts import _connect as triage_db      # the same read-only connection used by the Alerts page

TRIAGE_HOST = lab.ip("ai-mw")                  # IP from lab.json
TRIAGE_PORT = 8000
MIN_SECONDS_BETWEEN_LOOKUPS = 2               # the outside services have daily limits; do not hammer them
_last_lookup = {"time": 0.0}
_lock = threading.Lock()


def token():
    return os.environ.get("TRIAGE_LOOKUP_TOKEN", "")


def check_address(text):
    """Returns (ip, problem). Only real public internet addresses may be looked up."""
    try:
        address = ipaddress.ip_address((text or "").strip())
    except ValueError:
        return None, "That is not an IP address."
    if not address.is_global:
        return None, ("That is a private or lab address (" + str(address) + "). "
                      "It is never sent to an outside service - and no outside service knows it.")
    return str(address), None


def lookup(text):
    """Ask the triage app about one public IP address."""
    ip, problem = check_address(text)
    if problem:
        return {"problem": problem}
    if not token():
        return {"problem": "IP lookup is not set up: TRIAGE_LOOKUP_TOKEN is missing from the "
                           "console's .env file."}
    with _lock:
        wait = MIN_SECONDS_BETWEEN_LOOKUPS - (time.time() - _last_lookup["time"])
        if wait > 0:
            time.sleep(wait)
        _last_lookup["time"] = time.time()

    path = "/ip/" + ip + "?" + urllib.parse.urlencode({"token": token()})
    connection = http.client.HTTPConnection(TRIAGE_HOST, TRIAGE_PORT, timeout=25)
    try:
        connection.request("GET", path)
        reply = connection.getresponse()
        body = reply.read().decode(errors="replace")
    except OSError:
        return {"problem": "The triage app did not answer on port 8000."}
    finally:
        connection.close()

    if reply.status == 401:
        return {"problem": "The triage app refused the console's lookup token."}
    if reply.status == 400:
        try:
            return {"problem": json.loads(body).get("detail", "The triage app refused that address.")}
        except json.JSONDecodeError:
            return {"problem": "The triage app refused that address."}
    if reply.status != 200:
        return {"problem": f"The triage app answered HTTP {reply.status}."}
    try:
        return {"result": json.loads(body)}
    except json.JSONDecodeError:
        return {"problem": "The triage app's answer could not be read."}


def recent_lookups(limit=15):
    """Addresses already checked, straight from the triage app's cache. No outside service is asked."""
    try:
        with triage_db() as connection:
            rows = connection.execute(
                "SELECT ip, checked_at, verdict FROM ip_checks ORDER BY checked_at DESC LIMIT ?",
                (limit,)).fetchall()
    except Exception as problem:
        return {"problem": str(problem), "rows": []}
    return {"problem": None,
            "rows": [{"ip": row["ip"], "checked_at": row["checked_at"], "verdict": row["verdict"]}
                     for row in rows],
            "read_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
