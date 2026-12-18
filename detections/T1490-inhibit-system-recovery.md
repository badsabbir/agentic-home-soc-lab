# Detection: T1490 Inhibit System Recovery (backup/recovery destruction)

**Why it exists:** coverage test T1490 (2026-12-18). Atomic Red Team's T1490 files ARE installed on
win-target (unlike T1562.001/T1070.001). Test run: **Atomic Test 1, "Windows - Delete Volume Shadow
Copies"** (`vssadmin.exe delete shadows /all /quiet`). This is a classic ransomware pre-step: destroy the
backups and recovery points before encrypting, so the victim cannot just roll back.

**MITRE ATT&CK:** T1490 Inhibit System Recovery.

**Data:** Sysmon Event ID 1 (process creation), index `sysmon`. Matches the most common real-world
commands for this technique, not only the one tested, so the alarm also covers variants without a
separate test:
| Command seen | Technique variant |
| --- | --- |
| `vssadmin ... delete shadows` | delete shadow copies (Atomic test 1) |
| `wmic ... shadowcopy delete` | delete shadow copies via WMI (Atomic test 2) |
| `wbadmin ... delete catalog` / `delete systemstatebackup` | delete Windows Backup (Atomic tests 3/7) |
| `bcdedit ... recoveryenabled no` | disable Windows Recovery Console repair (Atomic test 4) |
| PowerShell `Win32_Shadowcopy` + `.Delete()` | delete shadow copies via PowerShell/WMI (Atomic test 5) |

**Baseline (all time, win-target, checked 2026-12-18):** ZERO process-creation events matching any of these
commands, ever. Any match is new.

```spl
index=sysmon host=win-target EventCode=1
    (CommandLine="*vssadmin*" AND CommandLine="*delete*shadow*")
    OR (CommandLine="*shadowcopy*" AND CommandLine="*delete*")
    OR (CommandLine="*wbadmin*" AND (CommandLine="*delete catalog*" OR CommandLine="*delete systemstatebackup*"))
    OR (CommandLine="*bcdedit*" AND CommandLine="*recoveryenabled*no*")
| table _time, host, User, Image, ParentImage, CommandLine
```

## Alert settings (CLONE the T1047 alarm, so the webhook secret is never typed)
| Setting | Value |
| --- | --- |
| Name | `T1490 Inhibit system recovery` (must match ALERT_RULES exactly) |
| Description | `A command tried to delete backups or shadow copies (Sysmon 1) - ransomware precursor` |
| Schedule | cron `*/5 * * * *`, time range **Last 5 minutes** |
| Trigger | for each result |
| Throttle | field `host`, 30 minutes |
| Actions | Add to Triggered Alerts (severity High) + the Webhook (kept from the clone) |

## Known weaknesses
- Only covers the command-line patterns listed; a renamed binary or a script that calls the VSS COM API
  directly (no vssadmin/wmic/wbadmin/bcdedit in the command line) would not match.
- Windows 10/11 Home editions restrict manual shadow-copy creation (`vssadmin create shadow`) to
  Server/Windows 8, so on this win-target the delete command may report "No items found that satisfy the
  query" even when run - the ATTEMPT is still the signal, whether or not a real shadow copy existed to
  delete.
- An attacker who stops the forwarder first: "Health - Host silent" is the safety net.
