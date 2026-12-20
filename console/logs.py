"""Live logs page for the SOC Console (Phase 6, last item).

The newest events from every machine that sends logs, refreshed by the page every 15 seconds, with
filters for host, user and event type. Same safety rules as the Hunt page: nothing typed is passed to
Splunk as-is. The console BUILDS the search from checked pieces:

  event type  one of a fixed list (each maps to a fixed piece of SPL below)
  host        letters, digits, dot, dash, underscore only
  user        letters, digits, dot, dash, underscore, dollar only - matched anywhere in the user fields
  range       one of a fixed list
  rows        one of a fixed list

The read-only account may run only 3 searches at a time and the status bar uses one. So:
  - the same question is answered from a 10-second memory (two open tabs = one search, not two)
  - only one live-logs search runs at a time; a second asker waits for the first answer
"""
import re
import threading
import time
from datetime import datetime

from status import splunk_search

ALL_LOGS = "(index=sysmon OR index=wineventlog OR index=suricata)"
# key -> (what the page shows, the fixed SPL piece)
TYPES = {
    "all":        ("Everything", ALL_LOGS),
    "process":    ("Program started", "index=sysmon EventCode=1"),
    "network":    ("Network connection", "index=sysmon EventCode=3"),
    "dns":        ("DNS question", "index=sysmon EventCode=22"),
    "file":       ("File created", "index=sysmon EventCode=11"),
    "registry":   ("Registry change", "index=sysmon (EventCode=12 OR EventCode=13 OR EventCode=14)"),
    "logon":      ("Logon / logoff", "index=wineventlog (EventCode=4624 OR EventCode=4625 OR EventCode=4634"
                                     " OR EventCode=4648 OR EventCode=4740)"),
    "account":    ("Account change", "index=wineventlog (EventCode=4720 OR EventCode=4722 OR EventCode=4726"
                                     " OR EventCode=4732 OR EventCode=4738)"),
    "powershell": ("PowerShell script", "index=wineventlog EventCode=4104"),
    "suricata_alert": ("Suricata alert", "index=suricata event_type=alert"),
    "suricata":   ("All network (Suricata)", "index=suricata"),
}
RANGES = {"5m": "-5m", "15m": "-15m", "1h": "-1h"}
LIMITS = {"50": 50, "100": 100}
HOST_OK = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
USER_OK = re.compile(r"^[A-Za-z0-9._$-]{1,64}$")
FIELDS = ["_time", "index", "host", "EventCode", "User", "TargetUserName", "SubjectUserName",
          "Image", "CommandLine", "DestinationIp", "DestinationPort", "QueryName", "TargetFilename",
          "TargetObject", "IpAddress", "ScriptBlockText",
          "event_type", "src_ip", "dest_ip", "dest_port", "proto", "alert.signature",
          "http.hostname", "http.url", "tls.sni", "dns.rrname"]

# plain names for the event codes this page shows (anything else shows as "Sysmon 7", "Windows 4799")
SYSMON = {"1": "Program started", "3": "Network connection", "5": "Program ended", "7": "DLL loaded",
          "8": "Remote thread", "10": "Process access", "11": "File created", "12": "Registry key",
          "13": "Registry value", "14": "Registry rename", "22": "DNS question", "23": "File deleted"}
WINDOWS = {"4624": "Logon", "4625": "Failed logon", "4634": "Logoff", "4648": "Logon with other account",
           "4672": "Admin logon", "4720": "Account created", "4722": "Account enabled",
           "4726": "Account deleted", "4732": "Added to group", "4738": "Account changed",
           "4740": "Account locked out", "4104": "PowerShell script", "1102": "Security log cleared",
           "104": "Event log cleared", "4698": "Scheduled task created"}

_memory = {}                  # search text -> (time, answer)
_lock = threading.Lock()      # one live-logs search at a time
_hosts = {"at": 0.0, "list": []}
MEMORY_SECONDS = 10
HOSTS_SECONDS = 300


def build(form):
    """Turn the filters into one safe search string, or explain what is wrong."""
    kind = TYPES.get(form.get("type") or "all")
    if kind is None:
        return None, "Unknown event type."
    window = RANGES.get(form.get("range") or "15m")
    if window is None:
        return None, "Unknown time range."
    limit = LIMITS.get(str(form.get("limit") or "50"))
    if limit is None:
        return None, "Unknown number of rows."
    parts = [kind[1]]

    host = (form.get("host") or "").strip()
    if host:
        if not HOST_OK.match(host):
            return None, "A host name may only hold letters, digits, dot, dash and underscore."
        parts.append(f"host={host}")

    user = (form.get("user") or "").strip()
    if user:
        if not USER_OK.match(user):
            return None, "A user name here may only hold letters, digits, dot, dash, underscore and $ (leave out the PC name and the backslash)."
        # Sysmon writes PC\user in User; Windows logs split it into Target/SubjectUserName
        parts.append(f'(User="*{user}*" OR TargetUserName="*{user}*" OR SubjectUserName="*{user}*")')

    search = ("search " + " ".join(parts) + f" earliest={window}"
              f" | head {limit} | table " + ", ".join(FIELDS))
    return search, None


def label(row):
    """A plain name for what kind of event this is."""
    index, code = row.get("index", ""), (row.get("EventCode") or "").strip()
    if index == "sysmon":
        return SYSMON.get(code, f"Sysmon {code}".strip())
    if index == "wineventlog":
        return WINDOWS.get(code, f"Windows {code}".strip())
    if index == "suricata":
        kind = row.get("event_type") or "event"
        return "Suricata alert" if kind == "alert" else f"Network: {kind}"
    return index or "?"


def who(row):
    return (row.get("User") or row.get("TargetUserName") or row.get("SubjectUserName") or "").strip()


def what(row):
    """The one detail that matters most for this kind of event, in one line."""
    if row.get("index") == "suricata":
        flow = f"{row.get('src_ip', '')} -> {row.get('dest_ip', '')}:{row.get('dest_port', '')}".strip()
        extra = (row.get("alert.signature") or row.get("http.hostname") or row.get("tls.sni")
                 or row.get("dns.rrname") or row.get("proto") or "")
        return f"{extra}  ({flow})" if extra else flow
    for name in ("CommandLine", "QueryName", "TargetFilename", "TargetObject"):
        if (row.get(name) or "").strip():
            return row[name].strip()
    if (row.get("DestinationIp") or "").strip():
        return f"{row.get('Image', '')} -> {row['DestinationIp']}:{row.get('DestinationPort', '')}".strip()
    if (row.get("ScriptBlockText") or "").strip():
        return " ".join(row["ScriptBlockText"].split())[:300]
    if (row.get("IpAddress") or "").strip() not in ("", "-"):
        return f"from {row['IpAddress']}"
    return (row.get("Image") or "").strip()


def shape(rows):
    return [{"time": (row.get("_time") or "").replace("T", " ")[:19],
             "host": row.get("host", ""), "type": label(row), "user": who(row),
             "what": what(row)[:400], "index": row.get("index", "")}
            for row in rows]


def hosts():
    """Hosts that sent anything in the last 24 hours, for the dropdown. Asked at most every 5 minutes."""
    if time.time() - _hosts["at"] < HOSTS_SECONDS:
        return _hosts["list"]
    try:
        rows = splunk_search(f"| tstats count where {ALL_LOGS} earliest=-24h by host", timeout=30)
        found = sorted({r.get("host", "") for r in rows if HOST_OK.match(r.get("host", ""))})
    except (RuntimeError, OSError):
        return _hosts["list"]            # keep the old list; the page still works with "all hosts"
    _hosts.update(at=time.time(), list=found)
    return found


def run(form):
    search, problem = build(form)
    if problem:
        return {"problem": problem, "spl": None, "rows": None}
    with _lock:
        kept = _memory.get(search)
        if kept and time.time() - kept[0] < MEMORY_SECONDS:
            return kept[1]
        try:
            rows = splunk_search(search, timeout=45)
        except RuntimeError as trouble:
            return {"problem": str(trouble), "spl": search, "rows": None}
        except OSError:
            return {"problem": "Splunk did not answer on port 8089.", "spl": search, "rows": None}
        answer = {"problem": None, "spl": search, "rows": shape(rows), "count": len(rows),
                  "ran_at": datetime.now().strftime("%H:%M:%S")}
        _memory.clear()                  # keep only the newest answer: small and always fresh
        _memory[search] = (time.time(), answer)
        return answer


def choices():
    """What the page's dropdowns offer (the server is the only list that counts)."""
    return {"types": [[key, name] for key, (name, _) in TYPES.items()],
            "ranges": list(RANGES), "limits": list(LIMITS), "hosts": hosts()}
