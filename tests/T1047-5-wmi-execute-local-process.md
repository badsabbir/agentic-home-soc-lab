# Test T1047-5: WMI Execute Local Process (2026-12-17)

**Technique:** T1047 Windows Management Instrumentation (Execution)
**Atomic test:** T1047-5, GUID b3bdfc91-b33e-4c6d-a5c8-d64bee0276b3
**Command:** `wmic process call create notepad.exe` (run through cmd.exe) - cleanup: `wmic process where name='notepad.exe' delete`
**Snapshot:** `before-coverage-tests` taken first (2026-12-17).

## Run 1 - 03:56:32 (before the new alarm)
Sysmon recorded the whole chain, with its own technique tags:

| Time | Program | Started by | Sysmon tag |
| --- | --- | --- | --- |
| 03:56:11 + 03:56:32 | whoami.exe x2 | powershell.exe | T1033 - Atomic's own fingerprint (-ShowDetails + the run) |
| 03:56:33.135 | cmd.exe `/c wmic process call create notepad.exe` | powershell.exe | T1059.003 |
| 03:56:33.326 | wmic.exe | cmd.exe | T1047 |
| **03:56:33.630** | **notepad.exe** | **C:\Windows\System32\wbem\WmiPrvSE.exe** | T1047 |

Key sign: a program whose parent is the WMI worker `WmiPrvSE.exe`. No alarm was built for that -> 🟡 seen.

**Baseline before building an alarm:** last 7 days on win-target, WmiPrvSE.exe started exactly ONE program -
this test's notepad.exe. So "any program started by WmiPrvSE.exe" would have had zero false alarms that week.

## New alarm: `T1047 Program started by WMI`
Detection `detections/T1047-wmi-process-creation.md`, playbook `playbooks/T1047-wmi-process.md`, triage rule in
`middleware/main.py` (min severity Medium). Splunk alert made by cloning the Masquerading alert (keeps the
webhook secret), every 10 min, throttle host 1 h. The search sends the time and the user (2026-12-12 lesson).

## Run 2 - 04:24:09 (with the new alarm)
- 04:30 alarm run -> Discord card **#34 "T1047 Program started by WMI on win-target"**: Medium, Need more data,
  "labadmin started notepad.exe on win-target at 2026-12-17 04:24:10". Right time, right user, right severity.
- To improve: the summary does not say "via WMI", and the next step looked at network connections instead of the
  playbook's step 2 "who asked WMI?". Tighten the playbook wording.

## Result
**✅ caught** (from 2026-12-17, with the new alarm). Before it: 🟡 seen, no alarm.
