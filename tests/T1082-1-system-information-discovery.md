# Test: T1082-1 System Information Discovery

| Item | Value |
| --- | --- |
| Date | 2026-12-11, 00:46:33 (Get-Date before the run: 00:46:31) |
| Target | win-target |
| Tool | Atomic Red Team, `Invoke-AtomicTest T1082 -TestNumbers 1` (prereqs met) |
| Run as | WIN-TARGET\labadmin over SSH, executor command_prompt |

## What the test does
`cmd.exe /c systeminfo & reg query HKLM\SYSTEM\CurrentControlSet\Services\Disk\Enum` - Windows version,
patches, hardware, network cards, and the disk model (here: "VMware Virtual NVMe" - how malware spots a
virtual machine / analysis lab and stays quiet).

## What Sysmon / Splunk recorded (Event ID 1)
| Time | Program | Parent | Sysmon tag | Whose |
| --- | --- | --- | --- | --- |
| 00:46:30.433, 00:46:31.003, 00:46:33.150 | whoami.exe (no arguments) | powershell.exe | T1033 | **Atomic Red Team itself** (one per Invoke-AtomicTest call) |
| 00:46:33.590 | cmd.exe `/c systeminfo & reg query ...Disk\Enum` | powershell.exe | T1083 (mis-tag) | the test |
| 00:46:33.826 | systeminfo.exe | cmd.exe | T1033 (mis-tag) | the test |
| 00:46:36.282 | reg.exe `query HKLM\...\Disk\Enum` | cmd.exe | T1083 (mis-tag) | the test |
The correct technique for all three test rows is T1082 (reg query also T1012 Query Registry).

## Did an alarm go off?
- 00:50 runs: `T1033 Account discovery burst` result_count **0**, `T1087 PowerShell discovery burst`
  result_count **0**. No Discord card.
- The T1033 alert's 30-minute throttle (it fired at 00:30) cannot explain it: a throttle only suppresses the
  action, the search still counts results - and it counted 0.
- As predicted: T1087's burst knows "systeminfo" but only for powershell.exe; T1033's list has no systeminfo
  and Atomic's whoami alone is 1 tool.

## Result
- **🟡 seen, no alert.**
- **Gap:** `systeminfo` and VM-detection registry queries from cmd.exe raise nothing. On their own they are
  common admin commands (low value alone), but together with other discovery in a short time they are the
  classic post-break-in pattern -> fold them into the planned "kinds of discovery" alert (see T1087.001-8),
  across cmd.exe AND PowerShell.
- **Privacy finding (fix before any demo):** `systeminfo` shows `Registered Owner: <my personal email>` on
  win-target - a personal email, next to the personal setup account already on the list.
  **Fixed 2026-12-18:** Registered Owner is now `SOC Lab`, and that account was removed.
- Side detail: win-target has 2 network cards - Ethernet0 192.168.10.129 (NAT/internet) and Ethernet1
  192.168.50.10 (lab). Confirms why Suricata on the lab card cannot see win-target's internet traffic.
