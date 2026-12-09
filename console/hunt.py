"""Hunt page for the SOC Console (step 6).

A web page that can run Splunk searches is the riskiest part of this console, so nothing typed here is
passed to Splunk as-is. The console BUILDS the search from checked pieces:

  index      must be one of the three the read-only account may read
  host       letters, digits, dot, dash, underscore only
  event code digits only
  keyword    quotes and backslashes removed, then wrapped in quotes
  range      one of a fixed list
  limit      one of a fixed list

The search is then shown to the analyst exactly as it was sent, so the page teaches SPL instead of
hiding it. The account behind it can only read sysmon, wineventlog and _internal and cannot change
anything in Splunk (proved in Part 1: creating a user came back HTTP 403).
"""
import re
from datetime import datetime

from status import splunk_search

INDEXES = {"sysmon": "sysmon", "wineventlog": "wineventlog",
           "both": "(index=sysmon OR index=wineventlog)", "_internal": "_internal"}
RANGES = {"15m": "-15m", "1h": "-1h", "4h": "-4h", "24h": "-24h", "7d": "-7d"}
LIMITS = {"50": 50, "100": 100, "200": 200}
HOST_OK = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
CODE_OK = re.compile(r"^[0-9]{1,5}$")
COLUMNS = ["_time", "index", "host", "EventCode", "User", "Image", "CommandLine",
           "DestinationIp", "QueryName", "TargetFilename"]


def build(form):
    """Turn the form into one safe search string, or explain what is wrong with it."""
    index = INDEXES.get(form.get("index") or "both")
    if index is None:
        return None, "Unknown index."
    window = RANGES.get(form.get("range") or "24h")
    if window is None:
        return None, "Unknown time range."
    limit = LIMITS.get(str(form.get("limit") or "100"))
    if limit is None:
        return None, "Unknown result limit."

    parts = [index if index.startswith("(") else f"index={index}"]

    host = (form.get("host") or "").strip()
    if host:
        if not HOST_OK.match(host):
            return None, "A host name may only hold letters, digits, dot, dash and underscore."
        parts.append(f"host={host}")

    code = (form.get("code") or "").strip()
    if code:
        if not CODE_OK.match(code):
            return None, "An event code is a number, for example 1 or 4624."
        parts.append(f"EventCode={code}")

    keyword = (form.get("keyword") or "").strip()
    if keyword:
        cleaned = re.sub(r'[\\"]', "", keyword)[:80]
        if not cleaned:
            return None, "That keyword was only quotes or backslashes."
        parts.append(f'"{cleaned}"')

    search = ("search " + " ".join(parts) + f" earliest={window}"
              f" | head {limit} | table " + ", ".join(COLUMNS))
    return search, None


def run(form):
    search, problem = build(form)
    if problem:
        return {"problem": problem, "spl": None, "rows": None}
    try:
        rows = splunk_search(search, timeout=60)
    except RuntimeError as trouble:
        return {"problem": str(trouble), "spl": search, "rows": None}
    except OSError:
        return {"problem": "Splunk did not answer on port 8089.", "spl": search, "rows": None}

    # keep only the columns that actually carried something, so the table stays readable
    used = [name for name in COLUMNS if any((row.get(name) or "").strip() for row in rows)]
    table = [{name: (row.get(name) or "") for name in used} for row in rows]
    return {"problem": None, "spl": search, "columns": used, "rows": table,
            "count": len(table), "ran_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
