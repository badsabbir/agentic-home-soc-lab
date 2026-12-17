# Playbook: Suricata network alert

**Alert:** `Suricata network alert` (Splunk, every 10 minutes)
**Fires when:** Suricata, the network sensor on ai-mw, matched one or more known attack patterns in traffic
between two machines. One alert = one source -> target pair in a 10-minute window.
**MITRE ATT&CK:** pick ONLY the one that fits the facts:
- **T1046 Network Service Discovery** = a scan where `source` is kali, the admin laptop or another lab machine
  (INSIDE the network). Never T1595 for these.
- **T1595 Active Scanning** = a scan where `source` is "OUTSIDE the lab". Only then.
- **T1071 Application Layer Protocol** (T1071.001 for web/HTTP) = `kind` is command-and-control.
- **T1190 Exploit Public-Facing Application** = `kind` is exploit attempt.

## What it means

Suricata compares network traffic with tens of thousands of known patterns. The facts list WHICH rules
fired (`signatures`), their kind (`categories`), the source and the target, and the target ports.
- "ET SCAN ..." rules = someone is **mapping** the target: knocking on doors (ports) to see which are open.
  It is the step BEFORE an attack. A scan alone does not mean the target was broken into.
- Exploit, trojan or command-and-control rules = something tried to **break in or remote-control**
  a machine. Much more serious.

## Read these facts first (version 2, 2026-12-12)

- `kind` says in plain words WHAT fired. **Use its words.** Write "scan" ONLY when `kind` starts with
  "scan". Never call command-and-control or a download a scan, and never call a scan a break-in.
- **Direction matters:** `src_name` -> `dest_name`. Write it the right way round: for a download, the SOURCE
  downloaded FROM the target (e.g. "win-target downloaded /tool.txt from kali with PowerShell").
- `host` is the machine to LOOK AT and `looked_at` says whether that is the source or the target.
  For command-and-control from a lab machine, `host` is the **SOURCE**: the machine taking orders.
- `src_name` and `dest_name` give both machines' lab names. Use them instead of bare IPs.
- `sends_sysmon`: only win-target sends Sysmon logs. If it says "no", do NOT suggest a Sysmon search on
  that machine; use the Suricata searches instead.

## Download: a machine fetched a file with a scripting tool

`kind` = download: rules about PowerShell, curl, wget, certutil or BITS user agents, or executable downloads.
Real browsers never call themselves "WindowsPowerShell" - a script or a person at a command line fetched a
file. After a break-in this is how attackers bring their tools (MITRE T1105 Ingress Tool Transfer).
- `host` is the SOURCE: the machine that downloaded. Look there: Sysmon 1 for the command (iwr,
  Invoke-WebRequest, DownloadFile, curl, bitsadmin) and its parent; Sysmon 11 for the file it wrote.
  ```spl
  index=sysmon host="<host>" EventCode=1 earliest=-30m (CommandLine="*iwr*" OR CommandLine="*WebRequest*" OR CommandLine="*Download*" OR CommandLine="*curl*" OR CommandLine="*bitsadmin*")
  | table _time, User, ParentImage, CommandLine
  ```
- In this lab, a download FROM kali (192.168.50.50) is the lab attack machine serving tools.
- **Severity: Medium** by default; **High** if the file is an executable / script, comes from OUTSIDE the lab,
  or other alerts hit the host. **MITRE: T1105.**

## Command-and-control (C2): a machine checking in for orders

Rules such as "ET MALWARE ...", "ET TROJAN ...", or names with CnC / C2, or the category "A Network Trojan
was detected", mean a program on the SOURCE is regularly **checking in with a remote controller** for
orders. That is worse than a scan: it suggests the source is already **compromised**.
- In this lab, `ET MALWARE Golang/Sandcat ...` from win-target to kali port 8888 is **Caldera's agent**
  (Sandcat) talking to Caldera. During a planned purple-team test or a Demo-button run it is expected.
- Look on the SOURCE (`host`) for the program that made the connection: Sysmon 3 (network connection)
  to `dest_ip` gives the program's path, then Sysmon 1 for what started it.
  ```spl
  index=sysmon host="<host>" EventCode=3 DestinationIp="<dest_ip>" earliest=-1h | stats count, values(DestinationPort) by Image
  ```
- **Severity: High.** **Decide:** Close only if it was a planned test (say who ran it and when);
  otherwise Escalate. Isolating the SOURCE stops it taking orders; a human decides.

## Normal or suspicious?

| Usually normal | Suspicious |
| --- | --- |
| The source is an approved scanner or a planned test (in this lab: kali during a purple-team exercise) | The source is OUTSIDE the lab, or a lab machine that should never scan (win-target, siem, case-bot) |
| Only "ET SCAN" signatures | Exploit, trojan, malware or command-and-control signatures |
| The target did not answer | The target answered and a real connection followed |
| Nothing new on the target afterwards | New programs, connections or files on the target shortly after |

## Severity guide

- **Medium (default):** a scan (ET SCAN, "Attempted Information Leak", "Potentially Bad Traffic") from a
  known lab machine.
- **High:** any of: the source is OUTSIDE the lab; suricata_severity is 1; a category about a trojan,
  exploit, privilege gain, web application attack or command-and-control; the target answered and new
  activity followed.

## Triage steps

1. **Who is the source?** Read `source` and `src_ip`. Is it an approved scanner or a planned test? What
   else did it do today?
   ```spl
   index=suricata src_ip="<src_ip>" earliest=-24h | stats count by event_type, dest_ip
   ```
2. **What exactly fired?** Read `signatures` and `categories`: only scans, or exploit / trojan / control?
3. **Did the target answer?** Look for real conversations between the two (web, TLS, SSH) and for the
   target's own record of the connection (Sysmon 3):
   ```spl
   index=suricata event_type!=alert ((src_ip="<src_ip>" dest_ip="<dest_ip>") OR (src_ip="<dest_ip>" dest_ip="<src_ip>")) earliest=-1h
   ```
   Only if `sends_sysmon` is "yes" (win-target):
   ```spl
   index=sysmon host="<host>" EventCode=3 (SourceIp="<src_ip>" OR DestinationIp="<src_ip>") earliest=-1h
   ```
4. **Anything on the target afterwards?** New programs (Sysmon 1), files (11), registry changes (13) on
   `<host>` in the hour after the alert, and any other alert on the same host.
5. **Has this source done this before?** Same `src_ip`, last 7 days.

## Decide

- **Close** if: the source is an approved scanner or a planned test, only scan signatures fired, and steps
  3 and 4 found nothing. Write who ran the test and when.
- **Escalate** if: the source is unknown or OUTSIDE the lab, exploit / trojan / control signatures fired,
  or the target answered and step 3 or 4 found activity.
- **Isolate the target** only if it shows signs of compromise (new programs or connections back to the
  source after the alert). A scan alone is not a reason to isolate: isolation cuts off the VICTIM, not the
  attacker. Blocking the source is a separate firewall decision. A human decides; the AI only recommends.

## Known blind spots

- Encrypted traffic: only names and certificates are visible.
- The VMs' internet traffic and DNS lookups go through their NAT cards, which Suricata does not watch.
- Slow scans spread over several 10-minute windows look smaller than they are.
