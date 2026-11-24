# Playbook: Account discovery burst (T1033)

**Alert:** `T1033 Account discovery burst` (Splunk, every 10 minutes)
**Fires when:** one user runs 2 or more different "who is on this machine" tools within 10 minutes.
**MITRE ATT&CK:** T1033 System Owner/User Discovery, T1087.001 Account Discovery: Local Account

## What it means

Someone checked who they are logged in as and which other accounts exist on the machine.

Attackers do this in the **first minutes after getting in**: they want to know whether they already have admin rights and which accounts are worth stealing next. Admins also do it while troubleshooting, so the alert alone does not prove an attack.

## Tools this alert looks for

| Tool | What it shows |
| --- | --- |
| `whoami.exe` | the current user (and with `/priv` or `/groups`, their rights) |
| `net.exe user` (starts `net1.exe`) | every local account |
| `wmic useraccount get` | every local account with details (full name, SID, enabled or not) |
| `quser.exe`, `qwinsta.exe` | who is logged in right now (not present on Windows Home) |

## Normal or suspicious?

| Usually normal | Suspicious |
| --- | --- |
| A known admin account, during working hours | A normal user account, or an account that never runs admin tools |
| Started by `powershell.exe` or `cmd.exe` that the admin opened | Started by Word, Excel, Outlook, a browser, `mshta.exe`, `wscript.exe`, `rundll32.exe` or a web server |
| One or two tools, then nothing else | Followed by more discovery (network, groups, shares) or by credential access |
| Same pattern seen on other days (routine) | First time ever for this user or machine |
| Plain commands | Encoded or hidden commands nearby (see the T1059.001 alert) |

## Severity guide

- **Low:** known admin, normal parent, nothing else happened. Close with a note.
- **Medium (default):** cannot tell yet who or why. Investigate the steps below.
- **High:** unusual parent (Office, browser, script host), a non-admin user, or other alerts on the same host within an hour.

## Triage steps

1. **Who and when?** Is `User` an admin who should be working at this time?
2. **Who started it?** Check `ParentImage`, and the parent of that parent:
   ```spl
   index=sysmon host="<host>" EventCode=1 earliest=-30m
   | table _time, User, ParentImage, Image, CommandLine
   | sort _time
   ```
3. **Has this happened before?** Same user, same host, last 30 days:
   ```spl
   index=sysmon host="<host>" User="<user>" EventCode=1 (Image="*\\whoami.exe" OR Image="*\\WMIC.exe" OR Image="*\\net.exe") earliest=-30d
   | timechart span=1d count
   ```
4. **What happened next?** Look 1 hour after the alert for:
   - new accounts (Security 4720) or users added to Administrators (4732)
   - network connections from the same parent process (Sysmon 3)
   - memory access to `lsass.exe` (Sysmon 10), a sign of password stealing
   - encoded PowerShell (alert `T1059.001 Encoded PowerShell`)
5. **Anything else on this host?** Other triggered alerts in the last 24 hours.

## Decide

- **Close** if: known admin, normal parent, nothing suspicious before or after. Write who and why in the note.
- **Escalate** if: any "Suspicious" column item is true, or step 4 finds anything.
- **Isolate the host** only if step 4 finds credential access, new admin accounts or contact with an unknown outside address. A human decides; the AI only recommends.

## Known blind spots

- Sysmon must record the tool. WMIC was missed until the config was fixed on 2026-11-23.
- The 30-minute throttle hides repeat activity by the same user on the same host. Always check what happened after the alert.
- PowerShell built-in commands (for example `Get-LocalUser`) do not start a new program, so this alert does not see them. PowerShell logging (Event 4104) does.
