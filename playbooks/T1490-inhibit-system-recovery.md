# Playbook: Inhibit system recovery (T1490)

**Alert:** `T1490 Inhibit system recovery` (Splunk, every 5 minutes)
**Fires when:** a process ran a command that deletes shadow copies, deletes Windows Backup, or disables
recovery (vssadmin/wmic/wbadmin/bcdedit patterns).
**MITRE ATT&CK:** T1490 Inhibit System Recovery.

## What it means

This is one of the strongest single warning signs of ransomware: attackers destroy backups and recovery
points right before encrypting files, so the victim cannot just restore and ignore the ransom. In the
summary, name the host, the user, the exact command (`CommandLine`), and the parent process
(`ParentImage`). If a detail is not in the facts, say so. Never invent who did it.

## Normal or suspicious?

On win-target this command has never run before this test.
| Usually normal | Suspicious |
| --- | --- |
| A lab owner running a planned test and saying so | Any other case, with no exception |
| | Right before or after other alerts (encryption, mass file rename, other defense-evasion alarms) |

## Severity guide

- **High (always):** there is no legitimate everyday reason to delete shadow copies or backups. No
  "Medium" case.

## Triage steps

1. **What command, by whom, from what parent?** Read `CommandLine`, `User`, `Image`, `ParentImage`, `_time`.
2. **Did it actually delete anything?** Shadow copies on this host may not exist to begin with (client
   Windows editions restrict `vssadmin create shadow`). Check for files changing en masse right after this
   event - that would mean encryption is already underway:
   ```spl
   index=sysmon host="<host>" EventCode=11 earliest="<_time>" latest="<_time>+10m"
   | stats count by Image
   ```
3. **What ran right before it?** Attackers usually do recon and gain footing before destroying backups.
   Check the 30 minutes before `_time` for other alerts or new processes on this host.
4. **Anything else on this host?** Other alerts in the last 24 hours.

## Decide

- **Close** only if the lab owner confirms a planned test or legitimate backup maintenance - say who and
  when.
- **Escalate** in every other case.
- **Isolate** if step 2 shows mass file changes starting - this is the point of no return for ransomware. A
  human decides; the AI only recommends.

## Known blind spots

- A script that calls the VSS COM API directly, bypassing vssadmin/wmic/wbadmin/bcdedit entirely, would not
  match this alarm's command-line patterns.
