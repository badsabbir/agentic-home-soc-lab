# Detection: T1105 Download command by a built-in tool

**Why it exists:** gap 7 of `tests/coverage-map.md`. Coverage test T1105-29 showed that a PowerShell download
is caught by Suricata only when it is plain web (HTTP) inside the lab. A download over secure web (HTTPS), or
through win-target's internet card (which Suricata does not watch), was seen only by Sysmon, and no alarm
watched for it.

This alarm looks at the **command** (Sysmon 1), so the kind of connection does not matter.

**MITRE ATT&CK:** T1105 Ingress Tool Transfer.

**Data:** `index=sysmon EventCode=1` (new process, `CommandLine`, `Image`, `ParentImage`, `User`).

Commands searched: `Invoke-WebRequest` / ` iwr `, `Invoke-RestMethod` / ` irm `, `DownloadFile`, `DownloadString`,
`Net.WebClient`, `Start-BitsTransfer`, `bitsadmin ... /transfer`, `certutil ... urlcache`, and any `curl.exe` /
`wget.exe`. The spaces around `iwr` and `irm` stop them matching longer words.

**Baseline (30 days on win-target, checked 2026-12-19):** 4 events = the 2 runs of coverage test T1105-29 on
2026-12-17 (`cmd.exe` -> `powershell.exe iwr -URI http://192.168.50.50:8000/tool.txt`), each seen as cmd.exe and
as powershell.exe. Nothing else. The `curl` calls in `scripts/Start-SocLab.ps1` run on the Linux machines, not
on win-target, and the Demo button does not download.

```spl
index=sysmon EventCode=1 (CommandLine="*Invoke-WebRequest*" OR CommandLine="* iwr *" OR CommandLine="*Invoke-RestMethod*" OR CommandLine="* irm *" OR CommandLine="*DownloadFile*" OR CommandLine="*DownloadString*" OR CommandLine="*Net.WebClient*" OR CommandLine="*Start-BitsTransfer*" OR CommandLine="*bitsadmin*/transfer*" OR CommandLine="*certutil*urlcache*" OR Image="*\\curl.exe" OR Image="*\\wget.exe")
| eval tool=case(match(CommandLine, "(?i)invoke-webrequest| iwr "), "Invoke-WebRequest", match(CommandLine, "(?i)invoke-restmethod| irm "), "Invoke-RestMethod", match(CommandLine, "(?i)downloadfile|downloadstring|net\.webclient"), "WebClient", match(CommandLine, "(?i)bits"), "BITS", match(CommandLine, "(?i)certutil"), "certutil", match(Image, "(?i)curl\.exe$"), "curl", match(Image, "(?i)wget\.exe$"), "wget", true(), "other")
| rex field=CommandLine "(?i)(?<url>https?://[^\s'\"]+)"
| eval where_from=case(isnull(url), "no web address in the command", match(url, "^(?i)https://"), "secure web (HTTPS)", true(), "plain web (HTTP)") . if(match(url, "^(?i)https?://192\.168\.50\."), ", inside the lab", if(isnull(url), "", ", outside the lab"))
| stats min(_time) AS _time, max(_time) AS last_seen, count, values(tool) AS tool, values(url) AS url, values(where_from) AS where_from, values(User) AS User, values(ParentImage) AS parent, values(CommandLine) AS command BY host
| eval last_seen=strftime(last_seen, "%Y-%m-%d %H:%M:%S")
```
Tested on the baseline: 1 row, host win-target, count 4, url `http://192.168.50.50:8000/tool.txt`,
where_from `plain web (HTTP), inside the lab`. No `host=` filter, so new Windows machines (Active Directory
later) are watched too.

## Alert settings (CLONE the T1070.003 alarm, so the webhook secret is never typed)
| Setting | Value |
| --- | --- |
| Name | `T1105 Download command by a built-in tool` (must match the triage app's ALERT_RULES exactly) |
| Description | `A built-in Windows tool ran a download command (iwr, WebClient, BITS, certutil, curl) - bringing in tools` |
| Schedule | cron `*/10 * * * *`, time range **Last 10 minutes** |
| Trigger | for each result |
| Throttle | field `host`, 1 hour |
| Actions | Add to Triggered Alerts (severity Medium) + the Webhook (kept from the clone) |

Playbook: `playbooks/T1105-download-command.md`. Triage app minimum severity: Medium.
**Code rule** (`apply_alert_rules` in `middleware/main.py`): if `where_from` contains `outside the lab` or
`secure web (HTTPS)`, the code sets High / Escalate, whatever the AI says (lesson from card #55).

## Live test (2026-12-19)
By hand on win-target as labadmin, at 01:13:21: `powershell.exe -NoProfile -Command "Invoke-WebRequest -Uri
https://www.example.com/ -OutFile $env:TEMP\example.html -UseBasicParsing"` (secure web, through the internet
card that Suricata does not watch: the case nothing caught before).
- **Card #57 "T1105 Download command by a built-in tool on win-target": High / Escalate.** ✅
- Wording faults: the summary said "downloaded Invoke-WebRequest from https://www.example.com/" (the tool, not
  the file), and the next step gave a time window of zero minutes. Playbook fixed: a fixed summary sentence
  ("downloaded <url> with <tool>") and a 30-minute window after the download.
- **Replay with the fixed playbook, 01:27** (`./send-test-alert.sh T1105-download`, saved on ai-mw as
  `test-alerts/T1105-download.json`): **card #58 High / Escalate**, summary "labadmin downloaded
  https://www.example.com/ with Invoke-WebRequest (secure web (HTTPS), outside the lab) ... started by powershell.exe",
  next step 01:13:21 to 01:43:21. ✅ Both wording faults fixed.
- Clean-up: `Remove-Item -Path $env:TEMP\example.html` on win-target.

## Known weaknesses
- Downloads by other programs (browser, the attacker's own tool, Caldera's agent) are not covered here: Suricata
  and Defender cover part of that.
- An address built from pieces or encoded (`-e`) gives no `url`. Encoded PowerShell has its own alarm (T1059.001).
- Code typed inside an open PowerShell window starts no new process: Sysmon 1 does not see it.
- One plain-web download inside the lab gives two cards: this one and the Suricata `download` card. Expected.
