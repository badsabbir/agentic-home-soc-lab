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

## Scheduled alert (Splunk)

Saved 2026-11-23 as **T1033 Account discovery burst** (app: Search & Reporting, private).

| Setting | Value |
| --- | --- |
| Schedule | Cron `*/10 * * * *` (every 10 minutes) |
| Time range | Last 10 minutes |
| Trigger | Number of results > 0, **for each result** |
| Throttle | 30 minutes, by `host,User` |
| Action | Add to Triggered Alerts, severity **Medium** (webhook to the AI app comes in Phase 3) |

Scheduled version of the search (no `bin`, because each run already covers 10 minutes):

```spl
index=sysmon EventCode=1
    (Image="*\\whoami.exe"
     OR Image="*\\quser.exe"
     OR Image="*\\qwinsta.exe"
     OR ((Image="*\\net.exe" OR Image="*\\net1.exe") AND CommandLine="*user*")
     OR (Image="*\\WMIC.exe" AND CommandLine="*useraccount*"))
| eval tool=lower(replace(Image, "^.*\\\\", ""))
| eval tool=if(tool="net1.exe", "net.exe", tool)
| stats dc(tool) AS different_tools, values(tool) AS tools, values(CommandLine) AS commands, count, min(_time) AS first_seen, max(_time) AS last_seen BY host, User
| where different_tools >= 2
| eval first_seen=strftime(first_seen, "%Y-%m-%d %H:%M:%S"), last_seen=strftime(last_seen, "%Y-%m-%d %H:%M:%S")
```
(2026-12-20: the last line was `| convert ctime(first_seen) ctime(last_seen)`, which wrote US-style times such as
`12/19/2026 01:46:18.417` on card #60. Now the same format as every other alarm. Same results, only the time format changed. Hand test 2026-12-20 03:53: `whoami; net user` -> 1 row, 2 tools, 3 events, `first_seen 2026-12-20 03:53:04`. **Live:** card #64 at the 04:00 run, Medium / Need more data, time written `2026-12-20 03:53:04`.)

**First automatic trigger:** 2026-11-23 21:40 CET, Medium, per result.

Health check (did the alert run, and what did it find?):

```spl
index=_internal sourcetype=scheduler savedsearch_name="T1033 Account discovery burst"
| table _time, status, result_count, alert_actions
```

**Throttle risk:** an attacker who triggers one harmless-looking alert gets 30 quiet minutes on the same host and user. When investigating, always look at activity **after** the alert too.

**Lesson:** twice "nothing showed up" because of Splunk filters (App: Home, Triggered Alerts filters), not missing data. Check filters and the time picker first.
