# Detection: Host silent (no Sysmon for 15 minutes)

**Why it exists:** from 27/11 22:42 to 02/12 20:11, win-target sent **no** security logs. Sysmon and the forwarder were running and the forwarder's own health logs kept arriving, but its event-log reader (`splunk-winevtlog`) had not started. For five days every detection was blind on that computer and nothing said so. Stopping log collection is also an attacker technique: **T1562.001** (disable or modify tools, for example stopping the forwarder) and **T1562.002** (disable Windows event logging).

**Data:** `index=sysmon`, every computer that sent Sysmon events in the last 24 hours.

```spl
| tstats max(_indextime) as last_received where index=sysmon by host
| eval minutes_silent = round((now() - last_received) / 60)
| eval last_received = strftime(last_received, "%Y-%m-%d %H:%M:%S")
| where minutes_silent > 15
```

| Piece | Meaning |
| --- | --- |
| `tstats max(_indextime) ... by host` | very fast: reads only Splunk's index summaries, gives the moment Splunk last **received** a Sysmon event from each computer |
| `now() - last_received` | seconds since we last heard from it, `/ 60` for minutes |
| `where minutes_silent > 15` | only the computers silent for more than 15 minutes |

**Why `_indextime` (received) and not `_time` (happened):** a stopped forwarder **catches up** when it starts again and sends the missed events with their original times. Measured by `_time`, the gap fills in afterwards and looks smaller than it was. "Is it still sending?" is about when Splunk received data.

## Version 2 (2026-12-19): to Discord, 30-minute pause

The first version only added a Triggered Alert inside Splunk, and its 2-hour throttle hid a second outage
(2026-12-19 02:25). Version 2 is a CLONE of the `T1070.003 PowerShell history cleared` alarm (so the webhook
secret is never typed), with exactly the same search as version 1:

| Setting | Value |
| --- | --- |
| Name | `Health - Host silent 15 min` (must match the triage app's ALERT_RULES exactly) |
| Description | `No Sysmon received from a computer for 15+ minutes - the SOC is blind there` |
| Schedule | cron `*/5 * * * *`, time range **Last 24 hours** |
| Trigger | for each result |
| Throttle | field `host`, **30 minutes** |
| Actions | Add to Triggered Alerts (severity Medium) + the Webhook (kept from the clone) |

Playbook: `playbooks/health-host-silent.md`. Triage app minimum severity: Medium.
The old alarm `Health - Host silent (no Sysmon 15 min)` is **disabled** (kept for its history).

**Test 2026-12-19 03:06:** `./send-test-alert.sh health-host-silent` (modelled on the real 02:25 outage) ->
**card #61 "Health - Host silent 15 min on win-target": Medium / Need more data**, "silent for 20 minutes since
2026-12-19 02:25:12", next step = check SplunkForwarder and splunk-winevtlog on win-target (playbook step 2). ✅
Splunk set-up done 03:12: new alarm saved (*/5, Last 24 hours, throttle host 30 min, Medium, Webhook), old alarm disabled.
Still to see once: a real outage reaching Discord through the new Splunk alarm.

## Alert settings (version 1, now disabled)

| Setting | Value | Why |
| --- | --- | --- |
| Name | `Health - Host silent (no Sysmon 15 min)` | |
| Schedule | cron `*/5 * * * *`, time range last 24 hours | every 5 minutes, so no outage longer than 15 minutes slips between two checks; a computer must have sent something in the last day to be "known" |
| Trigger | for each result | one alert per silent computer |
| Throttle | field `host`, 2 hours | a computer switched off at night gives one alert per 2 hours, not one every 15 minutes |
| Action | Add to Triggered Alerts, severity Medium | |

**Worst-case delay:** about 20 minutes (15 minutes of silence + up to 5 minutes until the next run).

## Testing log

| Date | Test | Detected? | Notes |
| --- | --- | --- | --- |
| 2026-12-02 20:55 | `Stop-Service SplunkForwarder` on win-target (what an attacker would do) | **No** (missed) | Splunk received nothing from 20:53 to 21:11, then 207 events at once at 21:12 (the forwarder catching up). The alert ran at 21:00 (silent 8 min) and 21:15 (already back): a 20-minute outage slipped **between two checks** of the first version (`_time`, every 15 min). Fixed: `_indextime`, every 5 min. |
| 2026-12-19 ~02:00 | Retest with the fixed version: `Stop-Service -Name SplunkForwarder` on win-target | **Yes** | Triggered Alert at **02:15:01** (Medium, per result, win-target), within the expected ~20 minutes. After `Start-Service` the forwarder sent again (73 Sysmon events in 15 min, newest 02:23:47). ✅ |
| 2026-12-19 02:25 | Not planned: `Stop-Service -Name SplunkForwarder` typed a second time in the same open PowerShell window (PowerShell 4104 at 02:25:12, labadmin; most likely the up-arrow). Forwarder off until 02:52:51 | **No (throttled)** | The alarm had fired at 02:15 and its 2-hour throttle per host kept it quiet until 04:15. Only the SOC Console status bar showed it. Found from the forwarder's own shutdown lines in `_internal` ("Service shutdown, stop pending" = a clean stop, not a crash) and the 4104 events sent after the restart. **Weakness: a second outage within 2 hours is missed.** |

## Known weaknesses

- **The 2-hour throttle hides a second outage** on the same computer (seen 2026-12-19 02:25). Fix planned: shorter throttle (e.g. 30 minutes) when the alarm goes to Discord.
- It only adds a Triggered Alert inside Splunk: no Discord card, no IRIS case. Someone has to look in Splunk to see it. Idea: give it the Webhook too, with a short playbook, so a blinded computer shows up in Discord like every other alarm.

- Only computers seen in the last 24 hours are checked; one silent for longer drops off the list. A fixed list of expected computers (a lookup) would fix that.
- It watches Sysmon only. A computer that sends Sysmon but no Windows logs (or the other way round) is not caught.
- A switched-off lab computer also triggers it. In a real SOC that is still worth a look.
