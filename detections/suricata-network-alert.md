# Detection: Suricata network alert (Phase 8)

**Why it exists:** Suricata on ai-mw (Phase 8) watches the traffic between the lab machines. Its alerts
land in `index=suricata`, but nothing told the analyst. This search turns them into ONE Splunk alert per
**source -> target pair** every 10 minutes, so a scan of 1,000 ports becomes one card, not 1,000.

**MITRE ATT&CK:** depends on the rule that fired - T1046 Network Service Discovery (scans inside the
network), T1595 Active Scanning (scans from outside), T1190 Exploit Public-Facing Application (exploit
rules), T1071 Application Layer Protocol (command-and-control rules).

**Data:** Suricata eve.json alerts, `index=suricata event_type=alert` (forwarded from ai-mw).

```spl
index=suricata event_type=alert NOT alert.signature="SURICATA *"
| stats count, dc(alert.signature) as kinds_of_alert, values(alert.signature) as signatures,
        values(alert.category) as categories, values(dest_port) as target_ports,
        min(alert.severity) as suricata_severity, min(_time) as _time, max(_time) as last_seen
        by src_ip, dest_ip
| eval src_name=case(src_ip="192.168.50.10","win-target", src_ip="192.168.50.20","ai-mw",
                     src_ip="192.168.50.30","siem", src_ip="192.168.50.40","case-bot",
                     src_ip="192.168.50.50","kali", src_ip="192.168.50.1","admin laptop", true(), src_ip)
| eval dest_name=case(dest_ip="192.168.50.10","win-target", dest_ip="192.168.50.20","ai-mw",
                      dest_ip="192.168.50.30","siem", dest_ip="192.168.50.40","case-bot",
                      dest_ip="192.168.50.50","kali", true(), dest_ip)
| eval all_rules=mvjoin(signatures," ; ")." ; ".mvjoin(categories," ; ")
| eval kind=case(match(all_rules,"(?i)ET (MALWARE|TROJAN)|CnC|C2|trojan|command and control"),
                   "command-and-control: a machine checking in with a remote controller for orders",
                 match(all_rules,"(?i)exploit|web application attack|privilege gain"),
                   "exploit attempt: something tried to break in",
                 match(all_rules,"(?i)ET SCAN"), "scan: knocking on doors (ports) to see which are open",
                 match(all_rules,"(?i)User.?Agent|PowerShell|curl|wget|certutil|BITS|python-requests|Go-http-client|Go HTTP|executable download|EXE download|DLL download"),
                   "download: a machine fetched a file with a scripting or command-line tool",
                 true(), "other suspicious traffic")
| eval host=if((like(kind,"command-and-control%") OR like(kind,"download%")) AND match(src_ip,"^192\.168\.50\."), src_name, dest_name)
| eval looked_at=case(host=src_name AND like(kind,"download%"), "the SOURCE (it is the machine that downloaded)", host=src_name, "the SOURCE (it is the machine taking orders)", true(), "the TARGET")
| eval source=case(src_ip="192.168.50.50","kali (lab attack machine)", src_ip="192.168.50.1","admin laptop",
                   match(src_ip,"^192\.168\.50\."),"another lab machine", true(),"OUTSIDE the lab")
| eval sends_sysmon=if(host="win-target","yes","no - only win-target sends Sysmon logs; use Suricata data")
| eval last_seen=strftime(last_seen,"%Y-%m-%d %H:%M:%S")
| fields _time host looked_at kind source src_ip src_name dest_ip dest_name target_ports count kinds_of_alert
         signatures categories suricata_severity sends_sysmon last_seen
```

| Piece | Meaning |
| --- | --- |
| `NOT alert.signature="SURICATA *"` | leaves out Suricata's own protocol-oddity rules (e.g. "excessive header repetition"): noisy, rarely an attack. They stay searchable in Splunk, they just do not page anyone |
| `stats ... by src_ip, dest_ip` | one row per attacker -> target pair, however many packets |
| `dc(alert.signature)` | how many DIFFERENT rules fired (5 kinds of port = a scan, not one stray packet) |
| `min(alert.severity)` | Suricata counts severity backwards: **1 = most serious**, 3 = least |
| `src_name`, `dest_name` | both machines' lab names, so the AI never has to guess which IP is which |
| `kind` | plain words for WHAT fired: command-and-control, exploit attempt, scan or other - the AI copies it, so a C2 check-in is no longer called a "scan" |
| `host=if(...)` | the machine to LOOK AT, which IRIS and Discord name in the title: the **source** for command-and-control from a lab machine (it is the one taking orders), otherwise the **target** |
| `sends_sysmon` | only win-target sends Sysmon; for any other host the AI is told to use Suricata data instead |
| `source=case(...)` | says plainly whether the source is kali, the admin laptop, another lab machine or OUTSIDE |

## Alert settings (made by cloning `T1087 PowerShell discovery burst`, so the webhook secret is never typed)
| Setting | Value |
| --- | --- |
| Name | `Suricata network alert` (must match the triage app's ALERT_RULES exactly) |
| Schedule | cron `*/10 * * * *`, time range **Last 10 minutes** |
| Trigger | for each result |
| Throttle | fields `src_ip,dest_ip`, 1 hour (the same pair does not page twice in an hour) |
| Actions | Add to Triggered Alerts + the Webhook to the triage app (kept from the clone) |

## 2026-12-12: version 2 (after the Demo button runs)
Cards #26 and #29 (Caldera's Sandcat agent on win-target checking in with Caldera on kali:8888, rule
2043217 "ET MALWARE Golang/Sandcat Plugin Activity (POST)") showed three faults of version 1:
1. the title said **"on kali"** - version 1 always named the TARGET, but in command-and-control the
   machine in trouble is the SOURCE (win-target);
2. the AI called it a **"scan"** - the facts had no plain description of what kind of traffic it was;
3. the next step said to check **Sysmon on 192.168.50.50** - kali sends no Sysmon logs.
Version 2 adds `kind`, `src_name`/`dest_name`, `looked_at` and `sends_sysmon`, and picks `host` by kind.
The throttle stays on `src_ip,dest_ip`. The playbook got a matching command-and-control section.

## 2026-12-17: version 3 - a "download" kind
Coverage test T1105-29 (PowerShell `iwr` download of tool.txt from kali:8000) set off two Suricata rules,
"ET INFO Observed WindowsPowerShell/5.1 User Agent Usage" and "ET INFO Windows Powershell User-Agent Usage".
Version 2 had no kind for them ("other suspicious traffic") and named the TARGET, so card **#44** said
"kali scanned win-target" and sent the analyst to kali. Version 3 adds the kind **download** (user-agent /
PowerShell / curl / wget / certutil / BITS / executable-download rules) and names the SOURCE (the machine that
downloaded). C2 is still checked first (the Caldera agent's Go user agent stays command-and-control), and SCAN before
download (nmap's "ET SCAN ... User-Agent" rules stay scans).

## Known weaknesses
- Encrypted traffic: Suricata sees only names and certificates, not the content.
- The VMs' internet traffic (and their DNS lookups) goes through their NAT cards, which Suricata does not watch.
- A very slow scan (a few ports per 10 minutes) gives one small alert per window instead of one big one.
- The IP -> name mapping is written in the search (now twice: src_name and dest_name); if lab.json changes, update it here too.
