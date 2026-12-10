# Playbook: Suricata network alert

**Alert:** `Suricata network alert` (Splunk, every 10 minutes)
**Fires when:** Suricata, the network sensor on ai-mw, matched one or more known attack patterns in traffic
between two machines. One alert = one source -> target pair in a 10-minute window.
**MITRE ATT&CK:** T1046 Network Service Discovery (a scan from inside the network), T1595 Active Scanning
(a scan from outside), T1190 Exploit Public-Facing Application (exploit rules), T1071 Application Layer
Protocol (command-and-control rules). Use only the ones that fit the signatures in the facts.

## What it means

Suricata compares network traffic with tens of thousands of known patterns. The facts list WHICH rules
fired (`signatures`), their kind (`categories`), the source and the target, and the target ports.
- "ET SCAN ..." rules = someone is **mapping** the target: knocking on doors (ports) to see which are open.
  It is the step BEFORE an attack. A scan alone does not mean the target was broken into.
- Exploit, trojan or command-and-control rules = something tried to **break in or remote-control**
  a machine. Much more serious.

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
