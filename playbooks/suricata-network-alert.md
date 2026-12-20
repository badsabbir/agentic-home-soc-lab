# Playbook: Suricata network alert

**Alert:** `Suricata network alert` (Splunk, every 10 minutes). Suricata, the network sensor on ai-mw, matched
known attack patterns in traffic between two machines. One alert = one source -> target pair in 10 minutes.

## Read these facts first
- `kind` says WHAT fired. **Use ONLY the section below that matches `kind`** (Scan, Download,
  Command-and-control or Other) and use its words. Never call one kind by another kind's name.
- **Direction:** `src_name` -> `dest_name`, written the right way round. Use these names, not bare IPs.
- `host` is the machine to LOOK AT; `looked_at` says whether that is the source or the target.
- `sends_sysmon`: only win-target sends Sysmon. If "no", suggest Suricata searches only, never Sysmon.
- `source` says whether the source is kali (lab attack machine), the admin laptop, another lab machine or OUTSIDE.

## Scan
`kind` starts with "scan" ("ET SCAN" rules): someone is knocking on doors (ports) to see which are open. It is
the step BEFORE an attack, not a break-in. MITRE: **T1046** if `source` is inside the lab, **T1595** only if
`source` is OUTSIDE. Severity Medium; High if the source is OUTSIDE.

## Download
`kind` = download (PowerShell, curl, wget, certutil, BITS user agents, executable downloads). The SOURCE
downloaded FROM the target, e.g. "win-target downloaded /tool.txt from kali with PowerShell". MITRE **T1105**.
`host` is the SOURCE. Look there (Sysmon 1 for the command and its parent, Sysmon 11 for the file):
```spl
index=sysmon host="<host>" EventCode=1 earliest=-30m (CommandLine="*WebRequest*" OR CommandLine="*Download*" OR CommandLine="*curl*" OR CommandLine="*bitsadmin*" OR CommandLine="*iwr*") | table _time, User, ParentImage, CommandLine
```
A download FROM kali is the lab attack machine serving tools. Severity Medium; High if the file is an
executable or script, comes from OUTSIDE, or other alerts hit the host.

## Command-and-control
`kind` = command-and-control ("ET MALWARE", "ET TROJAN", CnC, C2): a program on the SOURCE checks in with a
remote controller for orders, so the source may be compromised. MITRE **T1071** (T1071.001 for web).
`ET MALWARE Golang/Sandcat` from win-target to kali port 8888 is Caldera's agent: expected during a planned
test or Demo-button run. Look on the SOURCE (`host`) for the program making the connection:
```spl
index=sysmon host="<host>" EventCode=3 DestinationIp="<dest_ip>" earliest=-1h | stats count, values(DestinationPort) by Image
```
Severity High. Close only for a planned test (say who and when); otherwise Escalate.

## Other
`kind` = other suspicious traffic. Do NOT use the sections above and do NOT write "downloaded", "file",
"scan", "break-in" or "taking orders": say only what `signatures` say. Most often a **ping**
(`GPL ICMP PING *NIX`, `ICMP PING`): one machine asked another "are you there?". Write e.g. "kali pinged
siem once (rule GPL ICMP PING *NIX)." A few pings from kali or the admin laptop are usually a person checking
the lab. Many pings to many machines = mapping the network (**T1018**), only if the search below shows
several targets. Severity Medium; decision Need more data unless the facts say who pinged and why.
```spl
index=suricata src_ip="<src_ip>" earliest=-1h | stats count, dc(dest_ip) as targets, values(dest_ip) by event_type, proto
```

## Severity guide
- **Medium (default):** scans, pings and other traffic from a known lab machine.
- **High:** the source is OUTSIDE the lab; suricata_severity is 1; trojan, exploit, privilege gain, web
  application attack or command-and-control; or the target answered and new activity followed.
- Exploit attempt (`kind` = exploit attempt): MITRE **T1190**, severity High.

## Triage steps
1. **Who is the source?** Approved scanner or planned test? What else did it do today?
   `index=suricata src_ip="<src_ip>" earliest=-24h | stats count by event_type, dest_ip`
2. **What exactly fired?** Read `signatures` and `categories`.
3. **Did the target answer?** Real conversations between the two:
   `index=suricata event_type!=alert ((src_ip="<src_ip>" dest_ip="<dest_ip>") OR (src_ip="<dest_ip>" dest_ip="<src_ip>")) earliest=-1h`
   Only if `sends_sysmon` is "yes": `index=sysmon host="<host>" EventCode=3 (SourceIp="<src_ip>" OR DestinationIp="<src_ip>") earliest=-1h`
4. **Anything on `host` afterwards?** New programs, files and other alerts in the next hour (registry changes only on win-target: the Linux machines have no registry).
5. **Has this source done this before?** Same `src_ip`, last 7 days.

## Decide
- **Close** if the source is an approved scanner or planned test, only scan or ping rules fired, and steps 3
  and 4 found nothing. Write who ran it and when.
- **Escalate** if the source is unknown or OUTSIDE, exploit / trojan / control rules fired, or steps 3-4 found
  activity.
- **Isolate** only a machine showing signs of compromise. A scan alone is no reason: isolation cuts off the
  VICTIM, not the attacker. A human decides; the AI only recommends.

## Known blind spots
Encrypted traffic shows only names and certificates; NAT (internet) traffic is not watched; slow scans spread
over several 10-minute windows look smaller.
