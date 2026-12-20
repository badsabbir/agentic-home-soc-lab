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

---

# Version 2 (2026-12-11): discovery from PowerShell, cmd.exe, WMIC and built-in tools

**Why:** the coverage tests of 2026-12-11 (T1087.001-8 `net user`/`cmdkey`, T1082-1 `systeminfo` + VM
check, T1082-27 `wmic` x10) were all recorded by Sysmon but raised no alarm, because version 1 only
watched PowerShell (gap 1 in `tests/coverage-map.md`). The saved alert keeps its name
`T1087 PowerShell discovery burst` (Splunk cannot rename in place); only the search and the description
changed. Same schedule, time range, trigger, throttle and action as version 1.

**Renamed 2026-12-20 to `T1087 Discovery burst`** (Splunk: Clone with the new name, then disable the old one).
The triage app knows both names (`middleware/main.py`, ALERT_RULES); the playbook now says PowerShell, cmd,
WMIC and built-in tools, so the AI no longer writes "used PowerShell" for wmic-from-cmd bursts (card #59).
Test card #63 (saved test alarm, new name): playbook found, new wording used. **Slip during the rename:** the new
alarm's search box got the `| rest` check search by mistake, so card #65 (04:10) arrived "on None" with the
alarm's own settings as its facts - and with the old alarm already disabled, nothing watched for discovery for
about 20 minutes. Found by reading the raw alarm file on ai-mw (`~/triage-app/alerts/20261220-041002.json`).
Fixed 04:2x by copying the search from the old (disabled) alarm. Lesson: after cloning, check the search text,
not only the schedule and actions.
**Live after the fix:** card #66 at the 04:30 run, "T1087 Discovery burst on win-target", Medium / Need more data,
`whoami` + `tasklist` + `ipconfig` over SSH (parent OpenSSH/PowerShell), no card under the old name.

**New description:** `One host did 2+ kinds of discovery, or 10+ discovery commands, in 10 minutes
(PowerShell, cmd, WMIC and built-in tools)`

```spl
index=sysmon EventCode=1
| eval exe=lower(mvindex(split(Image,"\\"),-1))
| search exe IN ("powershell.exe","pwsh.exe","cmd.exe","wmic.exe","net.exe","net1.exe","whoami.exe","cmdkey.exe","systeminfo.exe","tasklist.exe","ipconfig.exe","nltest.exe","netstat.exe","arp.exe","hostname.exe","reg.exe")
| eval category=case(
    match(CommandLine,"(?i)net1?\s+(user|localgroup|group)|whoami|cmdkey|query\s+user|Get-Local(User|Group)|useraccount|win32_group|\$env:username"), "accounts",
    match(CommandLine,"(?i)tasklist|Get-Process|win32_process\b|wmic\s+process|Get-Service|win32_service|sc\s+query"), "processes",
    match(CommandLine,"(?i)net1?\s+(share|view)|Get-SmbShare"), "shares",
    match(CommandLine,"(?i)SecurityCenter2|AntiVirusProduct|Get-MpComputerStatus|Get-MpPreference"), "security-tools",
    match(CommandLine,"(?i)systeminfo|ipconfig|nltest|netstat|arp\s+-a|route\s+print|hostname|Get-NetIPConfiguration|Get-ADDomain|dsquery|\$env:userdomain|wmic.*\b(os|cpu|bios|computersystem|csproduct|baseboard|memorychip|logicaldisk|diskdrive|nicconfig)\b|win32_(operatingsystem|processor|bios|computersystem|videocontroller|logicaldisk|diskdrive)|reg\s+query.*(SystemBios|Disk\\\\Enum|VirtualBox|VMware)"), "system-network",
    true(), null())
| where isnotnull(category)
| stats dc(category) as kinds_of_discovery values(category) as what count as commands values(exe) as programs values(ParentImage) as started_by by host
| where kinds_of_discovery>=2 OR commands>=10
```

| What changed | Why |
| --- | --- |
| watches cmd.exe, WMIC and built-in tools (`net`, `cmdkey`, `systeminfo`, `reg` ...), not only PowerShell | the 2026-12-11 tests did their discovery from cmd.exe and WMIC |
| `exe` = program name taken from the end of `Image` | one short name per program, easy to list |
| second trigger **`commands>=10`** | "2 kinds" alone was not enough (see below) |
| new kind **`security-tools`** (antivirus / Defender checks) | Caldera checked `SecurityCenter2 ... AntiVirusProduct` on 2026-12-04; attackers nearly always do |
| `win32_process\b` | so `win32_processor` (hardware) is not counted as process discovery |
| `commands` and `programs` columns | show how big the burst was and which tools did it |

## The lesson: an alert that only works because of the test tool

Last night's tests in 10-minute slices (same windows as the alert):

| Slot | Test | Kinds | Commands |
| --- | --- | --- | --- |
| 00:20 | T1087.001-8 `net user`, `cmdkey` | 1 (accounts) | 13 |
| 00:40 | T1082-1 `systeminfo`, VM check | 2 | 7 |
| 00:50 | T1082-27 `wmic` x10 | 2 | 13 |

In the 00:40 and 00:50 slots the second kind ("accounts") came only from the **`whoami` that
Invoke-AtomicTest runs itself**. Without that fingerprint every test is **1 kind**, so "2+ kinds" would
have missed all three. Hence the second trigger: **10+ discovery commands in 10 minutes** (someone
hammering one area). Expected result without the fingerprint: 00:20 and 00:50 fire (13 commands each);
00:40 (one `systeminfo` + a VM check) stays quiet - accepted, a single `systeminfo` is normal admin work.

## Checks (2026-12-11)

- **Last 7 days with the new trigger:** besides last night's tests, three rows - all PowerShell:
  - 2026-12-04 15:40 and 2026-12-07 16:40: started by `C:\CalderaAgent\splunkd.exe` - Caldera discovery
    operations (12-04 also checked the antivirus, 12-07 also ran `Clear-History`). **True positives.**
    To confirm against Caldera's Operations list.
  - 2026-12-08 20:30: started by `C:\Windows\System32\OpenSSH\sshd.exe` - `hostname` + `Get-Service
    SplunkForwarder` while troubleshooting the forwarder over SSH. **False positive, accepted**: excluding
    sshd.exe would blind the alert to attackers who come in over SSH, and the 1-hour throttle limits it to one ping.
- **Caldera run of 2026-12-04** with the final search: 5 kinds (accounts, processes, security-tools, shares,
  system-network), 8 commands, programs powershell.exe + wmic.exe, started by `C:\CalderaAgent\splunkd.exe`.
- **Saved and running:** scheduled run 2026-12-11 01:50:00 Done, 0 events (nothing happening), job 168 KB
  vs 128 KB for the old search at 01:40.
- **Not done yet:** a live re-test (alert -> Discord card). Re-run T1087.001-8 and T1082-27 and confirm
  the card arrives *and* that it still fires without counting Atomic's `whoami`.

## Known weaknesses (version 2)

- Exactly one kind *and* fewer than 10 commands stays quiet (for example the T1082-1 slot).
- The alert window is "last 10 minutes" from each run, so a burst that straddles two runs can be split.
- `cmd.exe /c net user` counts twice (cmd.exe and net.exe both carry the words). Fine for "kinds", inflates
  "commands" a little.
- The program list and the word lists are not complete (no `quser`, `Get-CimInstance` variants ...); extend
  as tests find gaps.
