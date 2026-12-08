# Detection: PowerShell discovery burst (behaviour, not tools)

**Why it exists:** on 2026-12-03 a Caldera "Discovery" operation ran five techniques on win-target and **every tool-based detection missed them**, because Caldera did everything through **PowerShell** instead of launching `whoami.exe`, `net.exe` or `wmic.exe`. This detection catches the **behaviour** (one host doing several kinds of discovery in a short time) rather than specific tool names.

**MITRE ATT&CK:** T1087 Account Discovery, T1057 Process Discovery, T1135 Network Share Discovery, T1016/T1482 System/Domain Discovery, run via T1059.001 PowerShell.

**Data:** Sysmon Event ID 1 (process creation), `index=sysmon`.

```spl
index=sysmon EventCode=1 (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| eval category=case(
    match(CommandLine,"(?i)win32_useraccount|win32_group|Get-LocalUser|Get-LocalGroup|net\s+user|net\s+group|\$env:username"), "accounts",
    match(CommandLine,"(?i)win32_process|Get-Process|tasklist|win32_service|Get-Service"), "processes",
    match(CommandLine,"(?i)Get-SmbShare|net\s+share|net\s+view"), "shares",
    match(CommandLine,"(?i)nltest|dsquery|Get-ADDomain|\$env:userdomain|systeminfo|ipconfig|Get-NetIPConfiguration"), "system-network",
    true(), null())
| where isnotnull(category)
| stats dc(category) as kinds_of_discovery values(category) as what count values(ParentImage) as started_by by host
| where kinds_of_discovery >= 2
```

| Piece | Meaning |
| --- | --- |
| `case(... match ...)` | tags each PowerShell command with the kind of snooping it does |
| `dc(category) by host` | counts how many *different kinds* each host did (dc = distinct count) |
| `kinds_of_discovery >= 2` | fires on 2+ kinds in the window, which is the burst pattern, not one innocent command |
| `started_by` | the parent process, which exposes an agent like `C:\CalderaAgent\splunkd.exe` |

## Why the first attempt failed (a real lesson)

The first version scored discovery words **inside one command line** and needed a score of 2 per command. It returned **0 results**, because Caldera runs **one small command per technique**. Small, separate commands are how attackers stay quiet. The fix: stop judging single commands, and count distinct kinds of discovery **across the host** in a time window.

## Alert settings

| Setting | Value |
| --- | --- |
| Name | `T1087 PowerShell discovery burst` |
| Schedule | cron `*/10 * * * *`, time range **Last 10 minutes** |
| Trigger | for each result |
| Throttle | field `host`, 1 hour |
| Action | Add to Triggered Alerts, severity High |

## First test (2026-12-03, Caldera Discovery operation)

win-target did **4 kinds** of discovery (accounts, processes, shares, system-network) across 5 PowerShell commands between 22:59 and 23:02, all started by `C:\CalderaAgent\splunkd.exe`. Tool-based T1033 missed it; this detection caught it.

## Known weaknesses

- An attacker who does only **one** kind of discovery stays under the threshold of 2. That is the trade-off against false positives (admins often do one kind).
- PowerShell Script Block Logging (4104) would see commands even when Sysmon command lines are hidden; this uses Sysmon process creation only.
- The word lists are not exhaustive; new discovery commands should be added over time.
- A very slow attacker (one kind every 15 minutes) would spread across windows. A longer window catches more but alerts later.
