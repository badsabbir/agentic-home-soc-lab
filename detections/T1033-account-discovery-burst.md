# Detection: Account discovery burst (T1033 / T1087)

**What it catches:** one user running **2 or more different** "who is on this machine" tools within 10 minutes. One `whoami` is normal admin work; several discovery tools in a row look like an attacker exploring after breaking in.

**Data:** Sysmon Event ID 1 (process creation), index `sysmon`.

```spl
index=sysmon EventCode=1
    (Image="*\\whoami.exe"
     OR Image="*\\quser.exe"
     OR Image="*\\qwinsta.exe"
     OR ((Image="*\\net.exe" OR Image="*\\net1.exe") AND CommandLine="*user*")
     OR (Image="*\\WMIC.exe" AND CommandLine="*useraccount*"))
| eval tool=lower(replace(Image, "^.*\\\\", ""))
| eval tool=if(tool="net1.exe", "net.exe", tool)
| bin _time span=10m
| stats dc(tool) AS different_tools, values(tool) AS tools, values(CommandLine) AS commands, count BY _time, host, User
| where different_tools >= 2
```

## Notes

- `net.exe` starts `net1.exe` for the same command, so `net1.exe` is counted as `net.exe` (otherwise one `net user` would count as 2 tools).
- Splunk applies `OR` before `AND`: the brackets are required.

## Testing log

| Date | Test | Alerted? | Why |
| --- | --- | --- | --- |
| 2026-11-23 20:57 | Manual `whoami` + `net user` | Yes (2 tools, 3 events) | |
| 2026-11-23 18:35 | Atomic T1033-1 (`whoami`, `wmic useraccount`, `quser`, `qwinsta`) | **No** | Only `whoami` was logged: `WMIC.exe` is not in the Sysmon Balanced include list, and `quser`/`qwinsta` do not exist on this Windows edition. The Sysmon gap caused a missed alert. |
| 2026-11-23 21:20 | Atomic T1033-1 again, **after the Sysmon fix** | **Yes** (2 tools: `whoami.exe` + `wmic.exe`, 6 events) | Sysmon now records every WMIC start (`OriginalFileName is wmic.exe`, T1047). |

## Known weaknesses

- **Fixed 10-minute boxes:** two tools at 18:29 and 18:31 fall in different boxes and are not counted together.
- **Depends on Sysmon logging the tool.** Missing include rules = missed alerts (see WMIC above).
- Does not yet look at the parent process (for example `whoami` started by Word or a web server should alert even alone).
