# Test: T1082-27 System Information Discovery with WMIC

| Item | Value |
| --- | --- |
| Date | 2026-12-11, 00:57:58 |
| Target | win-target |
| Tool | Atomic Red Team, `Invoke-AtomicTest T1082 -TestNumbers 27` (GUID 8851b73a-3624-4bf7-8704-aa312411565c) |
| Run as | WIN-TARGET\labadmin over SSH, executor command_prompt |
| Why this test | re-check the November blind spot: `wmic useraccount get /ALL` ran during T1033-1 but left no Event ID 1 |

## What the test does
Ten `wmic` queries (CPU, memory, baseboard, BIOS, graphics card, OS, disk) - seen in the wild with the
Aurora Stealer (2022-2023), which profiles a machine before stealing from it. The last line,
`Get-WmiObject win32_bios`, is a PowerShell command fed to cmd.exe, so it never runs (a bug in the test).

## What Sysmon / Splunk recorded (Event ID 1)
| Time | Program | Command | Parent | Sysmon tag |
| --- | --- | --- | --- | --- |
| 00:57:54.028, :54.984, :57.926 | whoami.exe | (no arguments) | powershell.exe | T1033 - **Atomic itself** |
| 00:57:58.356 | cmd.exe | `/c wmic cpu get name & ... & Get-WmiObject win32_bios` | powershell.exe | T1059.003 |
| 00:57:58.498 - 00:58:00.268 | **WMIC.exe** x10 | `wmic cpu get name`, `wmic MEMPHYSICAL get MaxCapacity`, `wmic baseboard get product`, `... version`, `wmic bios get SMBIOSBIOSVersion`, `wmic path win32_VideoController get name / DriverVersion / VideoModeDescription`, `wmic OS get Caption,OSArchitecture,Version`, `wmic DISKDRIVE get Caption` | cmd.exe | **T1047** (correct) |
Also in the window, not the test: WmiPrvSE.exe 00:46:35 (Windows' WMI service, woken by `systeminfo` in
T1082-1 - normal) and msedge.exe crashpad 00:51:48 (background).

## Did an alarm go off?
01:00 runs, all **0 results**: Health - Host silent, Suricata network alert, T1033 Account discovery burst,
T1036.005 Masquerading, T1059.001 Encoded PowerShell, T1087 PowerShell discovery burst. No Discord card.
(T1033 only counts WMIC with `useraccount`.)

## Result
- **🟡 seen, no alert.**
- **The November WMIC blind spot is gone:** every WMIC.exe start is recorded, with full command line and
  the right tag. Why `wmic useraccount get /ALL` was missing on 2026-11-23 is **unexplained** - possibly
  the known forwarder problem (win-target's event-log helper stops while the service looks fine). Quick
  re-check some day: `wmic useraccount get name` and search for it.
- **Gap:** ten hardware/OS queries in 2 seconds (the Aurora Stealer pattern) raise nothing. Add WMIC to the
  planned "kinds of discovery" alert (gap 1 in the coverage map).

## Live re-test 2026-12-19 01:46 (with T1087 v2)
- `Invoke-AtomicTest T1082 -TestNumbers 27` + `wmic useraccount get name` on win-target as labadmin.
- Sysmon 1: **11 WMIC.exe** (the ten Atomic queries in 2 seconds, parent cmd.exe, and `useraccount get name`,
  parent powershell.exe).
- **Card #59 "T1087 PowerShell discovery burst on win-target": Medium / Need more data.** ✅ Caught live.
- The November mystery: the exact command that left no trace on 2026-11-23 is recorded now. Most likely the
  known forwarder problem (win-target's event-log reader stopped while the service looked fine).
- **Card #60 "T1033 Account discovery burst on win-target": Medium / Need more data** from the same run: Atomic's
  3 x `whoami` + `wmic useraccount get name` = 2 different account tools in 4 seconds. Correct. (Its time is written
  US-style, `12/19/2026 01:46:18.417`, from the T1033 search's own format: tidy some day.)
- Small wording point: the card says "used PowerShell", although 10 of 11 were `wmic` from cmd.exe. The alarm's
  name is still from version 1 (PowerShell only).

