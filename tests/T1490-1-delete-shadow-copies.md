# Coverage test T1490-1 Delete shadow copies (ransomware warning sign)

**Date:** 2026-12-18 (coverage test 14). **Run by:** the lab owner on win-target (labadmin), with Atomic Red Team.

## What was run
```powershell
Invoke-AtomicTest T1490 -TestNumbers 1
```
Atomic test 1, "Windows - Delete Volume Shadow Copies", runs:
```
vssadmin.exe delete shadows /all /quiet
```
In plain words: "delete every saved restore copy of the disk". Ransomware does this before it locks files,
so the victim cannot simply roll back.

## What happened
| Check | Result |
| --- | --- |
| Sysmon 1 (process creation) | `vssadmin.exe delete shadows /all /quiet` recorded |
| win-target's answer | no shadow copies existed to delete (Windows 10 Home restricts them) |
| Baseline | zero matching commands on win-target, ever, before this test |

The attempt itself is the warning sign, whether or not there was anything to delete.

## The alarm covers more than this one test
The same search also catches the usual variants, without a separate test each:
`wmic shadowcopy delete`, `wbadmin delete catalog` / `delete systemstatebackup`,
`bcdedit ... recoveryenabled no` and PowerShell `Win32_Shadowcopy` deletes.

## Result
✅ Caught on the first try: card #54. Details: `detections/T1490-inhibit-system-recovery.md`.
