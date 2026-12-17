# Playbook: Program started by WMI (T1047)

**Alert:** `T1047 Program started by WMI` (Splunk, every 10 minutes)
**Fires when:** a program was started by the WMI worker `WmiPrvSE.exe` (Sysmon Event 1, ParentImage).
**MITRE ATT&CK:** T1047 Windows Management Instrumentation.

## What it means

WMI is a built-in Windows management system. One of its powers is starting programs. When it does, the new
program's parent is `WmiPrvSE.exe`, not the person's own tool. Attackers use it because it starts programs
without a window and hides who asked. Commands like `wmic process call create ...`, PowerShell
`Invoke-WmiMethod` / `Invoke-CimMethod Win32_Process Create`, or remote tools such as wmiexec all end up here.
Always say in the summary that the program was **started via WMI (parent WmiPrvSE.exe)**. The best first next
step is triage step 2, **"who asked WMI?"**: the request a moment before the alert.

## Normal or suspicious?

| Usually normal | Suspicious |
| --- | --- |
| Known management software the admin installed (none on win-target as of 2026-12-17) | Shells or script hosts: cmd.exe, powershell.exe, rundll32.exe, mshta.exe, wscript.exe |
| The same program every day at the same time | Programs from user, temp or odd folders (not System32 / Program Files) |
| | A one-off program right after other alerts on the same host |

On win-target the 7-day baseline was ZERO programs started by WmiPrvSE.exe, so any hit is unusual.

## Severity guide

- **High (default):** WmiPrvSE.exe started a shell or script host (cmd, powershell, rundll32, mshta, wscript,
  cscript), or a program from a user/temp folder, or another alert hit the same host in the last hour.
- **Medium:** a harmless-looking program (for example notepad.exe or calc.exe) with no other activity -
  typical of a test, but still WMI execution.

## Triage steps

1. **What was started, as whom?** Read `programs`, `commands` and `User` in the facts.
2. **Who asked WMI?** Look for the request a moment BEFORE `_time`: `wmic.exe`, or PowerShell using
   Win32_Process / Invoke-WmiMethod / Invoke-CimMethod, and THEIR parent.
   ```spl
   index=sysmon host="<host>" EventCode=1 (Image="*\\wmic.exe" OR CommandLine="*Win32_Process*" OR CommandLine="*WmiMethod*" OR CommandLine="*CimMethod*") earliest=-30m
   | table _time, User, ParentImage, Image, CommandLine
   ```
3. **Was it remote?** A WMI request from another machine shows a network logon (Security 4624, logon type 3)
   just before, and no local wmic.exe. Remote WMI = possible lateral movement: more serious.
4. **What did the started program do?** Its children (ParentImage = the program), network connections
   (Sysmon 3) and new files (Sysmon 11) after `_time`.
5. **Anything else on this host?** Other alerts in the last 24 hours.

## Decide

- **Close** only if it was a planned test or known admin software - say who and when.
- **Escalate** if the program is a shell / script host, if step 3 shows a remote request, or step 4 shows
  activity.
- **Isolate** only if step 4 shows real attacker activity. A human decides; the AI only recommends.

## Known blind spots

- Machines without Sysmon (only win-target sends it today).
- WMI event subscriptions start programs through scrcons.exe, not WmiPrvSE.exe.
