"""Cases page for the SOC Console (step 8).

Reads the case list from DFIR-IRIS. Two things make this safe and honest:

 * The certificate is verified against IRIS's own certificate file (tls/iris-cert.pem), the same one
   the triage app and the Discord bot trust. No blind "--insecure" anywhere in this console.
 * Nothing in the lab lists cases today (the bot only creates them with /alerts/escalate), so the
   exact field names IRIS sends back are not known here. Instead of guessing, this module shows
   whatever columns IRIS really sends, and if IRIS refuses it repeats IRIS's own message.
"""
import http.client
import json
import os
import ssl
import threading
import time
from datetime import datetime
from pathlib import Path

from status import IRIS_HOST

HERE = Path(__file__).parent
IRIS_CERT = HERE / "tls" / "iris-cert.pem"
LIST_PATH = "/manage/cases/list"
CACHE_SECONDS = 60
_cache = {"time": 0.0, "data": None}
_lock = threading.Lock()

# shown first when IRIS sends them; anything else it sends is still shown, just after these
PREFERRED = ["case_id", "case_name", "case_open_date", "case_close_date", "state_name",
             "owner", "client_name", "classification"]
NICE = {"case_id": "Case", "case_name": "Title", "case_open_date": "Opened",
        "case_close_date": "Closed", "state_name": "State", "owner": "Owner",
        "client_name": "Customer", "classification": "Type"}


def _get(path):
    key = os.environ.get("IRIS_API_KEY", "")
    if not key:
        raise RuntimeError("IRIS_API_KEY is missing from the console's .env file")
    if not IRIS_CERT.exists():
        raise RuntimeError(f"no {IRIS_CERT.name} on ai-mw, so IRIS cannot be verified")
    context = ssl.create_default_context(cafile=str(IRIS_CERT))
    connection = http.client.HTTPSConnection(IRIS_HOST, 443, context=context, timeout=25)
    try:
        connection.request("GET", path, headers={"Authorization": f"Bearer {key}",
                                                 "Accept": "application/json"})
        reply = connection.getresponse()
        body = reply.read().decode(errors="replace")
    finally:
        connection.close()
    if reply.status == 401 or reply.status == 403:
        raise RuntimeError("IRIS refused the console's API key")
    if reply.status != 200:
        raise RuntimeError(f"IRIS answered HTTP {reply.status} for {path}")
    try:
        answer = json.loads(body)
    except json.JSONDecodeError:
        raise RuntimeError("IRIS's answer was not readable JSON")
    if answer.get("status") != "success":
        raise RuntimeError(f"IRIS said: {answer.get('message')}")
    return answer.get("data")


def _rows(data):
    """IRIS wraps its lists differently between versions - find the list wherever it is."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for name in ("cases", "data", "rows"):
            if isinstance(data.get(name), list):
                return data[name]
    return []


def get_cases(force=False):
    with _lock:
        if not force and _cache["data"] and time.time() - _cache["time"] < CACHE_SECONDS:
            return _cache["data"]
        read_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            rows = _rows(_get(LIST_PATH))
        except (RuntimeError, OSError, ssl.SSLError) as problem:
            data = {"problem": str(problem), "cases": None, "columns": None, "read_at": read_at}
            _cache.update(time=time.time(), data=data)
            return data

        seen = []
        for row in rows:
            if isinstance(row, dict):
                for name in row:
                    if name not in seen:
                        seen.append(name)
        columns = [name for name in PREFERRED if name in seen]
        columns += [name for name in seen if name not in columns and not name.startswith("_")][:4]

        cases, open_now = [], 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            item = {name: ("" if row.get(name) is None else str(row.get(name))) for name in columns}
            item["_id"] = str(row.get("case_id", ""))
            closed = str(row.get("case_close_date") or "").strip()
            item["_open"] = not closed
            if item["_open"]:
                open_now += 1
            cases.append(item)

        data = {"problem": None, "cases": cases, "columns": columns, "read_at": read_at,
                "counts": {"total": len(cases), "open": open_now, "closed": len(cases) - open_now},
                "iris_url": f"https://{IRIS_HOST}/manage/cases"}
        _cache.update(time=time.time(), data=data)
        return data
