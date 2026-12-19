# Test: T1033-1 System Owner/User Discovery

| Item | Value |
| --- | --- |
| Date | 2026-11-23, 18:35 |
| Target | win-target (Windows 10, Home edition likely) |
| Tool | Atomic Red Team, `Invoke-AtomicTest T1033 -TestNumbers 1` |
| Run as | WIN-TARGET\labadmin (admin, over SSH) |

## What the test does

From `cmd.exe`: `whoami`, `wmic useraccount get /ALL`, `quser`, `qwinsta`, then writes `computers.txt` and `usernames.txt`.

## What actually happened on the machine

| Command | Ran? | Note |
| --- | --- | --- |
| `whoami` | Yes | |
| `wmic useraccount get /ALL` | Yes | Listed all 7 local accounts, including `labadmin`, `sshd` and the personal Microsoft account used to set Windows up (with a real name; removed 2026-12-18) |
| `quser`, `qwinsta` | No | Not present on this Windows edition ("not recognized") |
| write `.txt` files | No | Depended on `qwinsta` |

## What Sysmon / Splunk recorded (Event ID 1)

| Time | Program | Parent | Sysmon tag |
| --- | --- | --- | --- |
| 18:35:25 | `cmd.exe` (whole test as one long command line) | `powershell.exe` | T1027 Obfuscated Files or Information |
| 18:35:32 | `cmd.exe /C whoami` | `cmd.exe` | T1059.003 Windows Command Shell |
| 18:35:42 | `whoami.exe` | `cmd.exe` | T1033 System Owner/User Discovery |
| 18:35:42 | `cmd.exe /c qwinsta ... \| findstr` | `cmd.exe` | T1059.003 Windows Command Shell |

## Result

- **Detected:** yes, by Sysmon tags (T1033, T1059.003, T1027). No Splunk alert rule yet.
- **Gap found:** `WMIC.exe` ran successfully but produced **no Event ID 1**. The Balanced config does not include it. An attacker listing every account with WMIC would not be seen.
- **Not a gap:** `quser` / `qwinsta` never started (program missing), so there was no process to record.

## Side observations

- 18:27:47 `csc.exe` (C# compiler) started by `powershell.exe`, tagged T1127. This was the Atomic Red Team **installer** compiling code. Attackers use the same trick, so the tag is useful, but this one was us.
- Background noise in the same window: Defender (`MpCmdRun.exe`), Edge update, `rundll32.exe`, `sc.exe`, `WmiPrvSE.exe`. Real detections must separate attacks from this normal activity.

## Next

- Write a Splunk detection rule for user/account discovery commands.
- Close the WMIC gap (add an include rule to the Sysmon config, or enable Windows process-creation auditing, Event 4688).

## Re-test after fixing the gap (2026-11-23, 21:20)

- **Fix:** added one rule to the Sysmon config, ProcessCreate include section:
  `<OriginalFileName condition="is" name="technique_id=T1047,...">wmic.exe</OriginalFileName>`.
  `OriginalFileName` is used instead of `Image` so a renamed `wmic.exe` is still caught.
- **Why the old config missed it:** WMIC appeared only in the NetworkConnect section (line 3826) and in a ProcessCreate rule that needs `useraccount;call;create` (account creation, T1136.001). Listing accounts (`useraccount get`) matched neither.
- Loaded with `Sysmon64.exe -c sysmonconfig.xml`. Sysmon logged its own change as **Event ID 16**, config hash `B7D95FFAF354E5FCDD814165EE3868740D3AFA1247AADFAD43628C3985B34B3D`.
- **Result:** detection `T1033-account-discovery-burst` fired: 2 different tools (`whoami.exe`, `wmic.exe`), 6 events, user `WIN-TARGET\labadmin`.
