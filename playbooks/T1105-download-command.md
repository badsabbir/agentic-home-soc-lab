# Playbook: Download command by a built-in tool (T1105)

**Alert:** `T1105 Download command by a built-in tool` (Splunk, every 10 minutes)
**Fires when:** on one Windows host, a built-in tool was started with a download command: PowerShell
`Invoke-WebRequest` / `iwr`, `Invoke-RestMethod` / `irm`, `Net.WebClient` (`DownloadFile`, `DownloadString`),
`Start-BitsTransfer`, `bitsadmin /transfer`, `certutil -urlcache`, or `curl.exe` / `wget.exe`. Seen in Sysmon 1
(the new process and its full command line), so it works for plain web, secure web (HTTPS) and the internet alike.
**MITRE ATT&CK:** T1105 Ingress Tool Transfer.

## What it means

After breaking in, attackers bring their own tools onto the machine. They like Windows' own programs for this,
because those are already there and look normal. One download command on its own can be harmless (a person
testing something), but it is a classic first step before something worse.

**Summary, written like this:** "`<User>` downloaded `<url>` with `<tool>` (`<where_from>`) on `<host>` at
`<time>`, started by `<parent>`." The `url` is WHAT was downloaded; the `tool` is only HOW. Never write that the
tool itself was downloaded. If a field is empty, write that it is not in the facts.

`where_from` says:
- `plain web (HTTP)` or `secure web (HTTPS)`: secure web hides the content from the network camera (Suricata)
- `inside the lab` (an address 192.168.50.x) or `outside the lab` (the internet, or any other network)

## Normal or suspicious?

Baseline on win-target (30 days, up to 2026-12-19): only the lab owner's own coverage test T1105-29 (2 runs on
2026-12-17, `cmd.exe` -> `powershell.exe iwr` from kali `http://192.168.50.50:8000/tool.txt`). Nothing from
normal work, Windows or installers. The lab's scripts and the Demo button do not download on win-target.
| Usually normal | Suspicious |
| --- | --- |
| The lab owner says a test or install was running at that time | Anything else |
| | `outside the lab`, or `secure web (HTTPS)` |
| | `parent` is Office, a browser, `wscript`/`cscript`/`mshta`, the Caldera agent, or another unusual program |
| | The file is saved in a user or temp folder and then run |
| | Other alerts on the same host in the last hour |

## Severity guide

- **High:** `where_from` contains `outside the lab` or `secure web (HTTPS)`, OR other alerts on the same host in
  the last hour, OR the downloaded file was run afterwards.
- **Medium:** plain web (HTTP) inside the lab, and nothing else on the host yet.
- Never Low: a download command was really run.

## Triage steps

1. **What, from where, by whom, when?** Read `tool`, `url`, `where_from`, `User`, `parent`, `command`, `_time`.
2. **Where was the file saved, and was it run?** Look for `-Outfile`, `-OutFile`, `DownloadFile(..., "<path>")` in
   `command`, then check that file in Sysmon (11 = file created, 1 = it was started). Time window: from `time` to
   **30 minutes after** `time` (never a window of zero minutes):
   ```spl
   index=sysmon host="<host>" (EventCode=11 OR EventCode=1) "<file name>"
   | table _time, EventCode, Image, TargetFilename, CommandLine
   ```
3. **Did the network see it?** Sysmon 3 (network connection) from the same program, and for plain web inside the
   lab, a "Suricata network alert" of kind `download` at the same time.
4. **Who started it?** Follow `parent` back in Sysmon 1 (its own `ParentImage`).
5. **Anything else on this host?** Other alerts on the same host in the last hour.

## Decide

- **Close** only if the lab owner confirms a planned test or install at that time, and steps 2 to 5 show nothing
  unplanned. Say who confirmed and when.
- **Escalate** in every other case.
- **Isolate** only if the downloaded file was run, or other attacker activity is on the host. A human decides;
  the AI only recommends.

## Known blind spots

- Downloads by other programs (a browser, the attacker's own tool, Caldera's agent talking to its server) are not
  covered: for those see Suricata (plain web inside the lab) and Defender.
- A command line that hides the address (built from pieces, or encoded with `-e`) has no `url`; the encoded case is
  caught by `T1059.001 Encoded PowerShell`.
- Code typed inside an already open PowerShell window starts no new process, so Sysmon 1 does not see it.
