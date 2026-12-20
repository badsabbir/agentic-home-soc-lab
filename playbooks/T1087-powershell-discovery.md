# Playbook: Discovery burst (T1087)

**Alert:** `T1087 Discovery burst` (Splunk, every 10 minutes; called `T1087 PowerShell discovery burst` before 2026-12-20)
**Fires when:** one host runs 2 or more different kinds of discovery, or 10 or more discovery commands, within 10 minutes (accounts, processes, shares, system/network). It watches PowerShell, cmd.exe, WMIC and built-in tools such as `net`, `whoami`, `systeminfo`, `tasklist`, `ipconfig`, `nltest`.
**MITRE ATT&CK:** T1087 Account Discovery, T1057 Process Discovery, T1135 Network Share Discovery, T1016/T1482 System/Domain Discovery, often run via T1059.001 PowerShell, T1059.003 cmd or T1047 WMI.

## What it means

Someone looked around the machine in several ways quickly, with PowerShell, cmd, WMIC or Windows' own small tools: who the accounts are, what is running, what network folders exist, and what domain or network it is on.

Attackers do this in the **first minutes after getting in**, to understand where they landed and what to steal next. Some use PowerShell to do this **without launching the obvious tools** (`whoami.exe`, `net.exe`); others run many small built-in tools in a row (for example ten `wmic` questions in 2 seconds, the Aurora Stealer pattern). This detection was built after a Caldera attack walked past the tool-based T1033 alert. **Read the facts for which program really ran** (the `tools` / programs list): do not assume PowerShell.

## Normal or suspicious?

| Usually normal | Suspicious |
| --- | --- |
| A known admin, during working hours, running a known script | Started by Office, a browser, a script host, or an unknown process |
| One kind of discovery (just processes, say) | Several different kinds in a few minutes (this alert) |
| Same pattern on other days | First time for this user or host |
| Parent is `explorer.exe` or a known admin tool | Parent is a program in a strange folder, e.g. `C:\CalderaAgent\splunkd.exe` |

## Severity guide

- **Medium (default):** cannot tell yet who or why. Investigate.
- **High:** unusual parent process, a non-admin user, the parent runs from a strange folder, or other alerts on the same host within an hour.

## Triage steps

1. **Who started it?** Look at the parent of the discovery commands (PowerShell, cmd or wmic). A program running from a user, temp or odd folder (not `System32` or Program Files) is a strong sign of an agent:
   ```spl
   index=sysmon host="<host>" EventCode=1 (Image="*\\powershell.exe" OR Image="*\\cmd.exe" OR Image="*\\WMIC.exe" OR Image="*\\net.exe" OR Image="*\\whoami.exe" OR Image="*\\systeminfo.exe") earliest=-30m
   | table _time, User, ParentImage, Image, CommandLine
   | sort _time
   ```
2. **Is the parent itself suspicious?** Check where the parent program lives and when it was created (Sysmon Event 11). A fake system name in the wrong folder is masquerading (see the `T1036.005` alert).
3. **Has this happened before?** Same host, same kind of burst, last 30 days.
4. **What happened next?** Look 1 hour after for: new accounts (Security 4720), network connections from the parent (Sysmon 3), credential access (Sysmon 10 on `lsass.exe`), new files (Sysmon 11).
5. **Anything else on this host?** Other triggered alerts in the last 24 hours (a masquerading or encoded-PowerShell alert near the same time is a strong signal).

## Decide

- **Close** if: a known admin running a known script, normal parent, nothing suspicious before or after. Write who and why.
- **Escalate** if: unusual parent, a non-admin user, or step 4 finds anything.
- **Isolate the host** only if the parent is an unknown program, credential access or new accounts appear, or there is contact with an unknown outside address. A human decides; the AI only recommends.

## Known blind spots

- An attacker who does only **one** kind of discovery stays under the threshold of 2.
- Very slow discovery (one kind every 15 minutes) can spread across time windows.
- The word lists are not exhaustive; add new discovery commands over time.
