"""The lab's machines, read from lab.json - the ONE place their names and IPs are written.

Everything else in the console asks this module (lab.ip("siem"), lab.machine("kali")...),
so a changed IP or name is edited once, not hunted through four files.
lab.json is checked strictly when the console starts: a mistake there stops the start with a
clear message, instead of quietly showing wrong information later.
"""
import ipaddress
import json
import re
from pathlib import Path

FILE = Path(__file__).parent / "lab.json"
NEEDED = ("kali", "win-target", "siem", "ai-mw", "case-bot")   # ids the code relies on
SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,40}$")             # also goes into Splunk searches
MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


def _load():
    data = json.loads(FILE.read_text())
    network = ipaddress.ip_network(data["network"])
    machines, seen_ips = {}, set()
    for m in data["machines"]:
        for field in ("id", "name"):
            if not SAFE_NAME.match(str(m.get(field, ""))):
                raise ValueError(f"lab.json: bad {field} {m.get(field)!r}")
        ip = ipaddress.ip_address(m["ip"])
        if ip not in network:
            raise ValueError(f"lab.json: {m['id']} has {ip}, outside {network}")
        if str(ip) in seen_ips or m["id"] in machines:
            raise ValueError(f"lab.json: {m['id']} - the same id or IP appears twice")
        seen_ips.add(str(ip))
        mac = str(m.get("mac") or "").strip().lower().replace("-", ":")
        if mac and not MAC.match(mac):
            raise ValueError(f"lab.json: {m['id']} has a mac that is not like aa:bb:cc:dd:ee:ff")
        logs_as = m.get("logs_as")
        if logs_as is not None and not SAFE_NAME.match(str(logs_as)):
            raise ValueError(f"lab.json: {m['id']} has a bad logs_as")
        demo = m.get("demo")
        if demo is not None:
            if not (SAFE_NAME.match(str(demo.get("ssh_user", ""))) and SAFE_NAME.match(str(demo.get("group", "")))):
                raise ValueError(f"lab.json: {m['id']} has a bad demo block (ssh_user, group)")
            demo = {"ssh_user": str(demo["ssh_user"]), "group": str(demo["group"])}
        machines[m["id"]] = {
            "id": m["id"], "name": m["name"], "ip": str(ip), "mac": mac,
            "role": str(m.get("role", "")), "os": str(m.get("os", "")),
            "runs": [str(x) for x in m.get("runs", [])],
            "logs_as": logs_as, "checks": [str(x) for x in m.get("checks", [])],
            "map": {"x": float(m["map"]["x"]), "y": float(m["map"]["y"]),
                    "sub": str(m["map"].get("sub", ""))},
            "demo": demo}
    missing = [i for i in NEEDED if i not in machines]
    if missing:
        raise ValueError(f"lab.json: missing machine(s) {missing} - the console needs them")
    links = [[a, b] for a, b in data.get("links", []) if a in machines and b in machines]
    return {"network": str(network), "machines": machines, "links": links}


LAB = _load()


def ip(machine_id):
    return LAB["machines"][machine_id]["ip"]


def machine(machine_id):
    return LAB["machines"].get(machine_id)


def demo_target(machine_id):
    """The machine, only if lab.json allows the Demo button to attack it (a "demo" block)."""
    m = LAB["machines"].get(machine_id)
    return m if m and m.get("demo") else None


def for_browser():
    """What the map needs. Everything in lab.json is fine to show to a logged-in analyst."""
    return {"network": LAB["network"], "links": LAB["links"],
            "machines": [{k: m[k] for k in ("id", "name", "ip", "role", "os", "map", "checks", "logs_as")}
                         for m in LAB["machines"].values()]}
