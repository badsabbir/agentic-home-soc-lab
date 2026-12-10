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
| eval host=case(dest_ip="192.168.50.10","win-target", dest_ip="192.168.50.20","ai-mw",
                 dest_ip="192.168.50.30","siem", dest_ip="192.168.50.40","case-bot",
                 dest_ip="192.168.50.50","kali", true(), dest_ip)
| eval source=case(src_ip="192.168.50.50","kali (lab attack machine)", src_ip="192.168.50.1","admin laptop",
                   match(src_ip,"^192\.168\.50\."),"another lab machine", true(),"OUTSIDE the lab")
| eval last_seen=strftime(last_seen,"%Y-%m-%d %H:%M:%S")
| fields _time host source src_ip dest_ip target_ports count kinds_of_alert signatures categories suricata_severity last_seen
```

| Piece | Meaning |
| --- | --- |
| `NOT alert.signature="SURICATA *"` | leaves out Suricata's own protocol-oddity rules (e.g. "excessive header repetition"): noisy, rarely an attack. They stay searchable in Splunk, they just do not page anyone |
| `stats ... by src_ip, dest_ip` | one row per attacker -> target pair, however many packets |
| `dc(alert.signature)` | how many DIFFERENT rules fired (5 kinds of port = a scan, not one stray packet) |
| `min(alert.severity)` | Suricata counts severity backwards: **1 = most serious**, 3 = least |
| `host=case(...)` | the TARGET's lab name, so IRIS and Discord say "on win-target" like the Sysmon alerts |
| `source=case(...)` | says plainly whether the source is kali, the admin laptop, another lab machine or OUTSIDE |

## Alert settings (made by cloning `T1087 PowerShell discovery burst`, so the webhook secret is never typed)
| Setting | Value |
| --- | --- |
| Name | `Suricata network alert` (must match the triage app's ALERT_RULES exactly) |
| Schedule | cron `*/10 * * * *`, time range **Last 10 minutes** |
| Trigger | for each result |
| Throttle | fields `src_ip,dest_ip`, 1 hour (the same pair does not page twice in an hour) |
| Actions | Add to Triggered Alerts + the Webhook to the triage app (kept from the clone) |

## Known weaknesses
- Encrypted traffic: Suricata sees only names and certificates, not the content.
- The VMs' internet traffic (and their DNS lookups) goes through their NAT cards, which Suricata does not watch.
- A very slow scan (a few ports per 10 minutes) gives one small alert per window instead of one big one.
- The IP -> name mapping is written in the search; if lab.json changes, update it here too.
