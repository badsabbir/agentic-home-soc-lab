# Coverage map: which attacks does the lab catch? (Phase 5)

Started 2026-12-11. One row per MITRE ATT&CK technique: attack win-target with it, then write down what
the lab saw. The point is not a perfect score - it is an honest list of what the SOC catches, what it only
records, and what it misses, so the gaps become the next detections.

**Legend**
- ✅ **caught** - an alert fired and reached Discord
- 🟡 **seen, no alert** - the logs in Splunk show it, but nothing raised an alarm
- ❌ **missed** - not even in the logs (a blind spot)
- ⏳ not tested yet

**How every test runs (same each time)**
1. Snapshot of win-target first (VMware), so any test can be undone completely.
2. Run the Atomic Red Team test on win-target over SSH as labadmin: `Invoke-AtomicTest <ID> -TestNumbers <n>`.
   Pick the test number with `Invoke-AtomicTest <ID> -ShowDetailsBrief` (numbers depend on the installed version).
3. Within 10-15 minutes: did a Discord card arrive? Search Splunk for the expected events.
4. Clean up: `Invoke-AtomicTest <ID> -TestNumbers <n> -Cleanup`.
5. Write the result in `tests/<ID>-<n>-<name>.md` (same layout as T1033-1) and update this table.
6. **Subtract the test tool's fingerprints:** Invoke-AtomicTest runs `whoami` on every call (seen
   2026-12-11, confirmed with a `-ShowDetailsBrief` call that ran no test: exactly one new whoami), and our own manual checks count too. An alert that only fires because of those is NOT a catch.

## Picture: the ATT&CK Navigator layer
`tests/attack-navigator-layer.json` colours MITRE ATT&CK by this map (green = caught, yellow = seen, grey =
not tested). To view it: open https://mitre-attack.github.io/attack-navigator/ -> **Open Existing Layer** ->
**Upload from local** -> pick the file. Update the file whenever a row below changes.

![ATT&CK coverage](../screenshots/attack-coverage.png)

## Already tested
| Technique | Tactic | How it was tested | Seen in | Alert | Result |
| --- | --- | --- | --- | --- | --- |
| T1033 System Owner/User Discovery | Discovery | Atomic T1033-1 (2026-11-23) | Sysmon 1 | T1033 Account discovery burst | ✅ |
| T1059.001 PowerShell (encoded) | Execution | Atomic T1059.001-17 | Sysmon 1 | T1059.001 Encoded PowerShell | ✅ |
| T1087/T1057/T1135/T1016 discovery via PowerShell | Discovery | Caldera "Discovery" operation (2026-12-03) | Sysmon 1 | T1087 PowerShell discovery burst | ✅ (the tool-based alert MISSED it first - the reason this alert exists) |
| T1036.005 Masquerading (fake splunkd.exe) | Defense Evasion | Caldera agent in C:\CalderaAgent | Sysmon 1 | T1036.005 Masquerading | ✅ See `docs/05-purple-team-caldera.md` and `detections/T1036.005-masquerading-splunkd.md` |
| T1046 Network Service Discovery | Discovery | nmap from kali (2026-12-10) | Suricata | Suricata network alert | ✅ See `docs/08-suricata.md` (Step 6 and Step 9) |
| T1071.001 Web Protocols (command-and-control) | Command and Control | Caldera agent via the SOC Console Demo button (2026-12-12, re-checked 2026-12-17) | Suricata (ET MALWARE Golang/Sandcat) | Suricata network alert v2 | ✅ cards #26 #29; **v2 live check 2026-12-17: card #31 'on win-target', command-and-control, next step on win-target**. See `docs/06-soc-dashboard-plan.md` (Demo button) |
| T1057 / T1135 / T1016 / T1518.001 / T1069.001 discovery via PowerShell | Discovery | Caldera Discovery from the Demo button (2026-12-12) | Sysmon 1 | T1087 discovery burst v3 | ✅ card #27, 5 kinds, correct time + labadmin |
| T1482 Domain Trust Discovery (`nltest /dsgetdc`) | Discovery | Caldera Discovery from the Demo button (2026-12-12) | Sysmon 1 | T1087 discovery burst v3 | ✅ card #27 - found by the MITRE live layer (an alarm named it, it was not on the map) |
| T1070.003 Clear Command History (`Clear-History`) | Defense Evasion | Caldera's automatic bootstrap step on every new agent (2026-12-17 02:44:56); by hand 2026-12-19 00:45:06 | Sysmon 1 + PowerShell 4104 | T1070.003 PowerShell history cleared | ✅ card #55 (alarm built 2026-12-19; AI said Medium, code rule now forces High / Escalate when not Caldera: replay card #56 High / Escalate) |
| T1018 Remote System Discovery | Discovery | Caldera Discovery step (2026-12-12) | - | - | ⏳ the step FAILED: no domain controller yet. Re-test after Active Directory |
| T1047 WMI (`wmic useraccount`) | Execution | seen during T1033-1 (2026-11-23) | - | - | ❌ then; **re-checked 2026-12-11 with T1082-27: WMIC.exe IS recorded now** (10 events, tag T1047). **2026-12-19: the exact command `wmic useraccount get name` recorded too** -> November miss = most likely the known forwarder problem |
| T1082-27 System Information Discovery with WMIC (Aurora Stealer pattern) | Discovery | Atomic T1082-27 (2026-12-11) | Sysmon 1 (WMIC.exe x10) | - | 🟡 seen, no alert. See T1082-27. **Alert added 2026-12-11 (T1087 v2): 13 commands in 10 min -> fires on the recorded data. Live re-test 2026-12-19 01:46: card #59 Medium / Need more data** ✅ |

## To test (in this order: harmless first, the ones that change Windows settings last)
| # | Technique | Tactic | Why an L1 analyst meets it | Should be seen in | Alert today? | Result |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | T1087.001 Local Account Discovery (`net user`) | Discovery | first thing after a break-in | Sysmon 1 | T1033 burst needs 2 DIFFERENT tools | 🟡 seen, no alert of its own (2026-12-11) - `net` + `cmdkey` count as 1 tool; the 00:30 alert only fired because of `whoami` runs by Atomic Red Team itself (and our own check). See T1087.001-8. ~~Alert added 2026-12-11 (T1087 v2): 13 commands~~ - **corrected 2026-12-12:** the test itself is only 8 commands (the 13 included Atomic's `whoami` and our own checks), so v2 missed it live. **T1087 v3** splits accounts into users / groups / credentials -> 3 kinds. **✅ caught live 2026-12-12: card #24** (02:20 run). |
| 2 | T1082 System Information Discovery (`systeminfo`) | Discovery | same | Sysmon 1 | no (T1087 burst = PowerShell only) | 🟡 seen, no alert (2026-12-11, both alerts 0 results at 00:50). See T1082-1. Still 🟡 with T1087 v2 on purpose: 1 kind + 7 commands (one `systeminfo` is normal admin work) |
| 3 | T1047 Windows Management Instrumentation | Execution | runs programs without a visible window | Sysmon 1 (notepad.exe with parent WmiPrvSE.exe) | **new: T1047 Program started by WMI** | ✅ caught 2026-12-17, card #34. See T1047-5 |
| 4 | T1059.003 Windows Command Shell | Execution | most attacks touch cmd.exe | Sysmon 1 + 11 (.bat dropped in Temp, then run) | **new: T1059.003 Batch file from a user folder** | ✅ caught 2026-12-17, card #35. See T1059.003-1 |
| 5 | T1053.005 Scheduled Task | Persistence / Execution | the classic way to survive a reboot | Sysmon 1 + 11 + 13 (Security 4698 NOT audited) | **new: T1053.005 New scheduled task** | ✅ caught 2026-12-17, card #36. See T1053.005-1 |
| 6 | T1547.001 Registry Run Keys | Persistence | start at every login | Sysmon 13 (+ 11 for Startup folders) | **new: T1547.001 Run key or Startup entry** | ✅ caught 2026-12-17, card #38 (card #37 = the `earliest=-14d` mistake). See T1547.001-1 |
| 7 | T1136.001 Create Local Account (+ T1098.007 added to Administrators) | Persistence | a new hidden admin | Security 4720 / 4732 + Sysmon 1 (password visible in the command line) | **new: T1136.001 New account or added to admins** | ✅ caught 2026-12-17, card #42 (before: only discovery cards #39/#40). See T1136.001-8 |
| 8 | T1105 Ingress Tool Transfer (certutil / PowerShell download) | Command and Control | how attackers bring their tools | Sysmon 1 + 3, Suricata (PowerShell user agent), **Defender log (new)** | **new: Defender detected a threat; Suricata v3 'download'** | ✅ certutil PREVENTED by Defender (card #43), PowerShell download caught by Suricata (card #45). Gap: HTTPS/internet downloads. See T1105-7-and-29 |
| 9 | T1218.011 Rundll32 | Defense Evasion | a Windows program abused to run code | Sysmon 1, Defender log | **new: T1218.011 Suspicious rundll32** + Defender alarm | ✅ script trick PREVENTED by Defender (card #46), Windows-DLL trick caught (card #47). See T1218.011-2-and-9 |
| 10 | T1070.001 Clear Windows Event Logs | Defense Evasion | hiding tracks - always serious | Security 1102, System 104 | **new: T1070.001 Event log cleared** | ✅ caught 2026-12-17, card #48 (run by hand - Atomic files missing). See T1070.001 |
| 11 | T1562.001 Disable or Modify Tools (Defender) | Defense Evasion | switching off the antivirus | Defender Operational log (5001/5007/5010/5012/5013) | **new: T1562.001 Defender protection switched off** | ✅ Tamper Protection BLOCKED the attempt (5013), caught 2026-12-18, card #50 (after a missing-playbook-file fix). See T1562.001 |
| 12 | T1003.001 LSASS Memory (credential dump) | Credential Access | stealing passwords from memory | Defender Operational log (1116/1117) | Defender detected a threat (existing alarm) | ✅ Defender BLOCKED and REMOVED the comsvcs.dll dump attempt (no dump file written), caught by the existing Defender alarm, card #49. Parent process not recoverable: Sysmon 1 for that command is missing, while process logging works (canary logged 2026-12-18). See T1003.001 |
| 13 | T1110.001 Password Guessing from kali | Credential Access | daily L1 alert: many failed logins | Security 4625 (burst) + 4740 (lockout) | **new: T1110.001 Password guessing** | ✅ caught 2026-12-18, card #53 (after fixing field names TargetUserName/IpAddress and a missing `host` field - see T1110.001). RDP not available (win-target is Windows 10 Home); used SMB via NetExec after Hydra's SMB module failed. Logon auditing was OFF lab-wide until this test - fixed with `auditpol`. |
| 14 | T1490 Inhibit System Recovery (`vssadmin delete shadows`) | Impact | a ransomware warning sign | Sysmon 1 (also covers wmic/wbadmin/bcdedit variants) | **new: T1490 Inhibit system recovery** | ✅ caught 2026-12-18, card #54, first try. win-target reported no shadow copies existed (Windows 10 Home restriction) - the ATTEMPT was still caught. See T1490-1. |

## Before the first test
- [x] win-target snapshot `before-coverage-tests` (needed before tests 5-14, which change Windows settings).
      **Confirmed 2026-12-20** with `vmrun listSnapshots`: it exists as `17/12 before-coverage-tests`.
- [x] Atomic Red Team installed: `C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1` and
      `C:\AtomicRedTeam\atomics` exist. It is not in PSModulePath (loaded by the profile), so over SSH
      import it by path each session.
- [x] Audit settings - checked from what REALLY arrives in Splunk (`index=wineventlog earliest=-7d | stats
      count by source, EventCode`), because `auditpol /get` fails over SSH with 0x522 "privilege not held"
      even in an elevated session (High Mandatory Level). Arriving in 7 days:
      - PowerShell/Operational **4104 script block logging: 5,125** - PowerShell content IS recorded
      - Security 4624 logon 791, 4672 special privileges 759, 5379, 4648 explicit-credential logon 237,
        4634 logoff 198, **4798 / 4799 group membership enumerated** (173 / 95) -> "User/Security Group
        Management" auditing is on, so 4720 (account created) should appear too
      - 4698 (scheduled task created) not seen yet: needs "Other Object Access Events" - test 5 will tell

## Gaps found so far -> next detection work
1. ~~**Discovery from cmd.exe**~~ **Done 2026-12-11: T1087 v2** (PowerShell + cmd + WMIC + built-in tools, fires on 2+ kinds OR 10+ commands in 10 min; see `detections/T1087-powershell-discovery-burst.md`). Live re-test still to do. Original note - (T1087.001-8, T1082-1): `net user`, `net localgroup`, `cmdkey /list`, `systeminfo`,
   VM-check `reg query` raise nothing on their own. Plan: one "kinds of discovery" alert across cmd.exe AND
   PowerShell (users, groups, saved credentials, logged-on users, system info), firing on 2+ kinds in 10 min.
2. ~~**WMIC invisible** (T1033-1, Nov)~~ - re-checked with T1082-27: WMIC.exe is recorded now. Include WMIC in gap 1's alert.
3. **Known false positive (accepted):** forwarder troubleshooting over SSH (2026-12-08 20:30, `hostname` +
   `Get-Service SplunkForwarder` from sshd.exe) trips T1087 v2. Not excluded: attackers use SSH too.
4. **siem disk before the next test night:** 8.8 GB free, only ~3.8 GB above the 5 GB where Splunk stops
   indexing (stable since the Spotlight fix, 2026-12-11 01:10). Check `ssh siem df -h /` first.
   **Checked 2026-12-19 01:43:** 7.9 GB free (lost ~1 GB in 8 days). All indexes together < 1 GB, limits in place.
   No new big grower: 2 old snap revisions removed, `apt-get clean`, `snap set system refresh.retain=2`.
   Headroom ~2.9 GB. Long-term fix still: a bigger virtual disk for siem (with the external drive).
5. ~~**Clear-History (T1070.003)** - Caldera wipes PowerShell's history on every new agent; Sysmon sees it, nothing alarms.~~
   **Alarm built 2026-12-19:** `detections/T1070.003-history-cleared.md`, live test card #55.
6. **Defender's log was not collected** - fixed 2026-12-17 (forwarder + "Defender detected a threat" alarm).
   ~~Still to sort out: 5007 x47 Defender settings changes before test T1562.001.~~ **Sorted 2026-12-18:** all 47 are
   Defender housekeeping; the T1562.001 alarm matches setting names only (see `detections/T1562.001-defender-protection-off.md`).
7. ~~**Download commands over HTTPS / internet** - only Sysmon sees them; no alarm yet (idea in T1105-7-and-29).~~
   **Alarm built 2026-12-19:** `detections/T1105-download-command.md` (watches the command, any connection). Live test: card #57 High / Escalate (HTTPS from the internet, 2026-12-19).
   (Plain-web PowerShell downloads are also caught by Suricata v3, card #45.)
8. ~~**Privacy before any demo:** win-target showed a personal Microsoft account and a personal email as Registered Owner.~~
   **Done 2026-12-18:** the personal account was removed (with its folder and 3 OneDrive tasks) and Registered Owner set to `SOC Lab`.
   **Snapshot tidy 2026-12-20:** new clean snapshot `after-privacy-cleanup` taken (checked: only lab accounts,
   Registered Owner `SOC Lab`), then the old `before-privacy-cleanup` deleted. win-target now has `Zero Baseline`,
   `17/12 before-coverage-tests`, `after-privacy-cleanup`.
