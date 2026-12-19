# Playbook: Host silent (no Sysmon for 15 minutes)

**Alert:** `Health - Host silent 15 min` (Splunk, every 5 minutes, pause 30 minutes per host)
**Fires when:** Splunk has RECEIVED no Sysmon event from a computer for more than 15 minutes, although that
computer sent Sysmon in the last 24 hours. Fields: `host`, `minutes_silent`, `last_received` (the moment
Splunk last received a Sysmon event from it).
**MITRE ATT&CK:** T1562.001 Impair Defenses: Disable or Modify Tools (stopping the log sender), T1562.002
Disable Windows Event Logging.

## What it means

The SOC is **blind** on this computer: no alarm can fire for it while this lasts. It is a health problem
OR an attack - stopping the log sender is a classic step before doing something unseen. In the summary,
always name the host, `minutes_silent` and `last_received`.

## Normal or suspicious?

History in this lab (see `docs/05-purple-team-caldera.md`, "Root cause of the silent forwarder"):
| Usually normal | Suspicious |
| --- | --- |
| The VM was switched off or paused (laptop asleep) and the lab owner says so | Anything else |
| Right after a boot: the forwarder is a delayed-start service and can hang "starting" for minutes (event 7022) | The forwarder service was STOPPED (`Stop-Service`, `sc stop`, `net stop`) |
| | The forwarder runs but its log reader `splunk-winevtlog` does not |
| | Other alerts on the same host just before `last_received` |

Real causes seen: a start-up race (fixed 2026-12-02 with delayed start), a planned test and a repeated
`Stop-Service` typed by the lab owner (2026-12-19).

## Severity guide

- **High:** the forwarder was stopped by a command, OR other alerts on the same host before `last_received`,
  OR `minutes_silent` is over 60 with the computer still switched on.
- **Medium:** not checked yet, or the lab owner says the computer was switched off or just booted.
- Never Low: while it lasts, the SOC cannot see this computer.

## Triage steps

1. **Since when?** Read `host`, `last_received`, `minutes_silent`.
2. **Is the computer on?** From the laptop: `ssh win "(Get-Service -Name SplunkForwarder).Status; (Get-Process -Name splunk-winevtlog -ErrorAction SilentlyContinue).Id"`.
   Running + a process number = sending should resume; Stopped = someone or something stopped it;
   Running with no process number = the log reader is gone (restart the forwarder).
3. **Did the forwarder say goodbye?** Its own diary still arrives when its log reader is gone:
   ```spl
   index=_internal host="<host>" sourcetype=splunkd ("Service shutdown" OR "Shutting down" OR log_level=ERROR) earliest=-2h
   | table _time, log_level, component, _raw
   ```
   "Service shutdown, stop pending" = a clean stop on request (a command or a shutdown), not a crash.
4. **Who stopped it?** After the forwarder runs again, it sends the missed events. Look for the stop command
   around `last_received`:
   ```spl
   (index=sysmon EventCode=1 host="<host>" (CommandLine="*Stop-Service*" OR CommandLine="*SplunkForwarder*" OR CommandLine="*net*stop*" OR CommandLine="*sc*stop*")) OR (index=wineventlog source="*PowerShell/Operational" EventCode=4104 host="<host>" (ScriptBlockText="*Stop-Service*" OR ScriptBlockText="*SplunkForwarder*"))
   | table _time, index, User, ParentImage, CommandLine, ScriptBlockText
   ```
5. **Anything else on this host?** Other alerts on the same host in the hour before `last_received`.

## Decide

- **Close** only if the lab owner confirms the computer was switched off, paused or rebooting, or a planned
  test, AND sending has resumed. Say who confirmed and when.
- **Escalate** in every other case.
- **Isolate** only if step 4 shows an unplanned stop together with other attacker activity. A human decides;
  the AI only recommends. (Isolating a blind computer does not bring its logs back.)

## Known blind spots

- A computer that never sent Sysmon in the last 24 hours is not checked at all.
- Only Sysmon is watched: a computer that sends Sysmon but no Windows logs is not caught.
