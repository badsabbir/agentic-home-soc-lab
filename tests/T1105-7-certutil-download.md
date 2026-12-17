# Test T1105-7: certutil download (urlcache) (2026-12-17)

**Technique:** T1105 Ingress Tool Transfer (Command and Control)
**Atomic test:** T1105-7, GUID dd3b61dd-7bbc-48cd-ab51-49ad1a776df0
**Changed to be realistic:** downloads from **kali** instead of GitHub (win-target's internet goes through its
NAT card, which Suricata does not watch). On kali: `~/tools-demo/tool.txt` (one harmless line), a TEMPORARY ufw
rule `allow proto tcp from 192.168.50.10 to any port 8000`, and `python3 -m http.server 8000 --bind 192.168.50.50`.
On win-target: `-InputArgs @{ remote_file = "http://192.168.50.50:8000/tool.txt"; local_path = "$env:TEMP\tool.txt" }`.

## Run 1 - 20:48:54: PREVENTED by Microsoft Defender
- Atomic: `Exception calling "Start": "Access is denied"` - the command never started; kali's server saw no
  request; no file in Temp.
- `Get-MpThreatDetection` on win-target: 20:48:56, **Trojan:Win32/Ceprolad.A** (Defender's name for certutil
  abuse), ActionSuccess True.
- **But the SOC was blind:** Defender's log was not collected (a known gap in the coverage map) - no alarm, no
  AI, no IRIS, no Discord. Nobody would have known an attack was just stopped.

## Fix
1. Forwarder: `configs/splunk-uf/inputs.conf` + `[WinEventLog://Microsoft-Windows-Windows Defender/Operational]`
   -> `index=wineventlog` (backup `inputs.conf.bak-2026-12-17` on win-target, forwarder restarted). The whole
   channel arrived: exactly ONE 1116 + ONE 1117 ever (this test); normal: scans, heartbeats, definition updates,
   **5007 x47 settings changes** (to sort out before T1562.001).
   Fields: `Threat_Name`, `Severity_Name`, `Action_Name`, `Path` = `CmdLine:_<the full blocked command>`
   (with kali's address), `Detection_User` SYSTEM (= Defender).
2. New alarm **`Defender detected a threat`** (1116 / 1117 / 1118 / 1119 action FAILED):
   `detections/defender-threat-detected.md`, `playbooks/defender-threat.md`, triage rule in `middleware/main.py`.

## Run 2 - 21:05:45 (with the new alarm)
Blocked again (1116 at 21:05:47, 1117 Remove at 21:06:02, in Splunk within seconds) -> card **#43 "Defender
detected a threat on win-target"**: High / Escalate, "A Trojan:Win32/Ceprolad.A was detected and removed by
Defender on win-target at 2026-12-17 21:05:47". Next step: find the parent of the blocked command.
- Missing in the summary: WHAT was blocked (a download from 192.168.50.50 = kali) -> playbook made stricter.

## Result
**✅ prevented + now alerted** (Defender blocks certutil downloads; the SOC now sees every Defender detection).
Still to test: a download Defender does NOT block (PowerShell), for the Sysmon side of T1105.
