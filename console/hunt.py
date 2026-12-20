"""Hunt page for the SOC Console (step 6).

A web page that can run Splunk searches is the riskiest part of this console, so nothing typed here is
passed to Splunk as-is. The console BUILDS the search from checked pieces:

  index      must be one of the indexes the read-only account may read
  host       letters, digits, dot, dash, underscore only
  ip         a real IPv4/IPv6 address (checked by Python), matched as source OR destination
  event code digits only
  keyword    quotes and backslashes removed, then wrapped in quotes
  range      one of a fixed list
  around     (2026-12-20) a moment as YYYY-MM-DD HH:MM:SS, parsed by Python -> fixed start/end 15 minutes
             either side (used by the Alerts drawer's "Show the logs around this"); replaces range
  limit      one of a fixed list

The search is then shown to the analyst exactly as it was sent, so the page teaches SPL instead of
hiding it. The account behind it can only read sysmon, wineventlog, suricata and _internal and cannot change
anything in Splunk (proved in Part 1: creating a user came back HTTP 403).
"""
import ipaddress
import re
import time
from datetime import datetime

from status import splunk_search

INDEXES = {"sysmon": "sysmon", "wineventlog": "wineventlog",
           "both": "(index=sysmon OR index=wineventlog)", "_internal": "_internal",
           # Phase 8: Suricata, the network camera on ai-mw (alerts, http, tls, ssh, dhcp)
           "suricata": "suricata", "suricata_alerts": "(index=suricata event_type=alert)",
           "everything": "(index=sysmon OR index=wineventlog OR index=suricata)"}
RANGES = {"15m": "-15m", "1h": "-1h", "4h": "-4h", "24h": "-24h", "7d": "-7d"}
LIMITS = {"50": 50, "100": 100, "200": 200}
AROUND_SECONDS = 15 * 60
HOST_OK = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
CODE_OK = re.compile(r"^[0-9]{1,5}$")
COLUMNS = ["_time", "index", "host", "EventCode", "User", "Image", "CommandLine",
           "DestinationIp", "QueryName", "TargetFilename",
           # Suricata's fields (only columns that hold something are shown)
           "event_type", "src_ip", "dest_ip", "dest_port", "alert.signature", "alert.severity",
           "http.hostname", "http.url", "tls.sni"]


def build(form):
    """Turn the form into one safe search string, or explain what is wrong with it."""
    index = INDEXES.get(form.get("index") or "both")
    if index is None:
        return None, "Unknown index."
    limit = LIMITS.get(str(form.get("limit") or "100"))
    if limit is None:
        return None, "Unknown result limit."
    around = (form.get("around") or "").strip()
    if around:
        try:
            moment = datetime.strptime(around, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None, "That is not a date and time (expected 2026-12-20 04:20:38)."
        middle = int(time.mktime(moment.timetuple()))
        when = f"earliest={middle - AROUND_SECONDS} latest={middle + AROUND_SECONDS}"
        # the events CLOSEST to the moment, then in time order (live 2026-12-20: "head" kept only the window's
        # last minute of noise and hid the moment itself)
        pick = f"| eval distance=abs(_time-{middle}) | sort 0 distance | head {limit} | sort 0 _time"
    else:
        window = RANGES.get(form.get("range") or "24h")
        if window is None:
            return None, "Unknown time range."
        when = f"earliest={window}"
        pick = f"| head {limit}"

    parts = [index if index.startswith("(") else f"index={index}"]

    host = (form.get("host") or "").strip()
    if host:
        if not HOST_OK.match(host):
            return None, "A host name may only hold letters, digits, dot, dash and underscore."
        parts.append(f"host={host}")

    ip = (form.get("ip") or "").strip()
    if ip:
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return None, "That is not an IP address (for example 192.168.50.50)."
        # Suricata names them src_ip/dest_ip, Sysmon SourceIp/DestinationIp
        parts.append(f"(src_ip={ip} OR dest_ip={ip} OR SourceIp={ip} OR DestinationIp={ip})")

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

    search = ("search " + " ".join(parts) + f" {when} {pick} | table " + ", ".join(COLUMNS))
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
