# Detection: T1047 Program started by WMI (WmiPrvSE.exe as parent)

**Why it exists:** coverage test T1047-5 (2026-12-17 03:56) - `wmic process call create notepad.exe`.
Sysmon recorded everything, but no alarm caught it as WMI execution. When WMI starts a program, the new
program's parent is NOT the tool that asked for it but the WMI worker **`WmiPrvSE.exe`**. Attackers use this
to start programs with fewer traces (no visible window, a parent that hides who asked).

**MITRE ATT&CK:** T1047 Windows Management Instrumentation (Execution).

**Data:** Sysmon Event ID 1 (process creation), `index=sysmon`.

**Baseline (2026-12-17, last 7 days on win-target):** WmiPrvSE.exe started exactly ONE program: the test's
notepad.exe. So on this machine the alarm is close to free of false alarms. Re-check the baseline on any new
machine (some management tools - SCCM, monitoring agents - start programs through WMI legitimately).

```spl
index=sysmon EventCode=1 ParentImage="*\\WmiPrvSE.exe"
| stats min(_time) as _time, max(_time) as last_seen, count, values(Image) as programs,
        values(CommandLine) as commands, values(User) as User by host
| eval last_seen=strftime(last_seen,"%Y-%m-%d %H:%M:%S")
```

| Piece | Meaning |
| --- | --- |
| `ParentImage="*\\WmiPrvSE.exe"` | only programs the WMI worker started |
| `min(_time) as _time` | the time of the first one, so the AI and IRIS get the real time (lesson of 2026-12-12) |
| `values(User) as User` | who they ran as, so the AI does not write "unknown user" |
| `by host` | one alert per machine |

## Alert settings (make it by CLONING an existing alert, so the webhook secret is never typed)
| Setting | Value |
| --- | --- |
| Name | `T1047 Program started by WMI` (must match the triage app's ALERT_RULES exactly) |
| Description | `A program was started by the WMI worker (WmiPrvSE.exe) - WMI execution` |
| Schedule | cron `*/10 * * * *`, time range **Last 10 minutes** |
| Trigger | number of results > 0, for each result |
| Throttle | field `host`, 1 hour |
| Actions | Add to Triggered Alerts (severity High) + the Webhook to the triage app (kept from the clone) |

## Known weaknesses
- Only WMI on the same machine. Remote WMI (T1047-6, wmiexec) also shows WmiPrvSE.exe as parent on the
  TARGET, so it is caught there too - but only on machines that send Sysmon (today: win-target).
- WMI event subscriptions (persistence, T1546.003) start programs through `scrcons.exe`, not WmiPrvSE.exe:
  not covered here.
- Legitimate management software that uses WMI would need an exception per program.
