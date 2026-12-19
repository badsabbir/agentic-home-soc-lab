# Phase 3: The local AI analyst

## Status (2026-11-27)

| Step | Status |
| --- | --- |
| Ollama 0.40.18 installed on `ai-mw` (192.168.50.20) as a service, starts on boot | Done |
| Ollama listens on `127.0.0.1:11434` only (not reachable from other VMs) | Done, checked with `ss -tlnp` |
| Model `llama3.1:8b` (4.9 GB) downloaded | Done |
| Hallucination and grounding tests | Done (below) |
| FastAPI app that receives Splunk webhooks and asks the AI | Done, live test passed |
| Playbooks the AI reads | T1033 and T1059.001 done (2026-11-27); 16 playbooks by 2026-12-18, one per alarm (see `playbooks/`) |
| App runs as a service (starts at boot, restarts on crash) | Done, reboot test passed |
| SQLite database: no alert lost on restart | Done, tested with a real restart |

## Install notes

- Installer downloaded to a file first, its web addresses reviewed (`grep -n "https://"`), then run. Not `curl ... | sh`.
- No graphics card, so CPU only: about **6–8 tokens per second** (roughly 5 words per second). The first answer takes about 10 s extra to load the model; it stays loaded for 5 minutes after use.
- Ollama has **no login**. It must only listen on `127.0.0.1`. Anyone who can reach port 11434 can use the model, fill the disk with downloads or send it malicious instructions.

### Problem: download kept failing

`ollama pull` stopped twice with `lookup ... on 127.0.0.53:53: i/o timeout` (DNS lookups timing out) and very low speed. Cause: weak Wi-Fi connection plus VMware NAT's DNS relay. Re-running `ollama pull` resumes the download. Fix if it repeats: point the NAT connection at public DNS:

```bash
sudo nmcli connection modify "Wired connection 1" ipv4.dns "1.1.1.1 8.8.8.8" ipv4.ignore-auto-dns yes
sudo nmcli connection up "Wired connection 1"
```

## Test: can the AI be trusted on its own?

| Test | Question | AI answer | Correct? |
| --- | --- | --- | --- |
| 1. Memory only | What is T1033 + one command? | "Spoofing identity", `wmic process create "notepad.exe"` | **No: hallucination** (T1033 is System Owner/User Discovery) |
| 2. With facts ("use ONLY the facts below") | Same question, with 3 lines of correct facts | System Owner/User Discovery, `whoami` | **Yes** |
| 3. Outside the facts | What is T1003? (not in the facts) | "Not in the facts." | **Yes: refused to guess** |

**Conclusion:** the model writes well from facts it is given and is unreliable from its own memory. So:

1. Every AI request must include the facts it needs (alert fields + the matching playbook). This is RAG: look up the right documents first, then ask.
2. The instructions must allow "Not in the facts" as an answer.
3. A human checks every AI report and makes every containment decision.

## Grounded prompt pattern

```text
Use ONLY the facts below. If the facts do not answer the question, say 'Not in the facts'.

FACTS:
- ...

QUESTION: ...
```

## Talking to the AI through its API

Ollama is free and runs locally: no account, no API key, no per-use cost, and alert data never leaves the lab.

```bash
curl --silent http://127.0.0.1:11434/api/generate --data '{
  "model": "llama3.1:8b",
  "prompt": "...",
  "format": "json",
  "stream": false,
  "options": { "temperature": 0 }
}' | jq --raw-output '.response' | jq
```

- `"format": "json"`: the answer itself must be valid JSON (no chatty text around it).
- `"temperature": 0`: no randomness, so the same alert gets the same report.
- Durations in the reply are in nanoseconds.

### First structured triage (facts only, no playbook)

```json
{
  "severity": "Medium",
  "summary": "An alert has been triggered indicating a potential account discovery activity on the host win-target.",
  "recommendation": "Investigate the host win-target for potential unauthorized access and review the user WIN-TARGET\\labadmin's account activity."
}
```

**Review:** correct and safe, but generic. It repeats the alert name, does not use the evidence it was given (that `wmic useraccount get /ALL` listed every account, the `powershell.exe` → `cmd.exe` chain), and the recommendation is not a concrete next step. Fix: give it a playbook with the specific triage questions, and ask for more fields (evidence, MITRE ID, questions to answer, confidence).

### Second triage: same alert, with the playbook (`playbooks/T1033-account-discovery.md`)

Run with `middleware/test-playbook.sh` on ai-mw (about 1–2 minutes).

```json
{
  "severity": "Medium",
  "summary": "Admin user WIN-TARGET\\labadmin ran multiple 'who is on this machine' tools within 10 minutes on host win-target.",
  "evidence": [
    "User: WIN-TARGET\\labadmin (admin)",
    "Tools: whoami.exe, wmic.exe",
    "Commands: whoami; wmic useraccount get /ALL",
    "Process chain: powershell.exe -> cmd.exe -> whoami.exe and wmic.exe"
  ],
  "mitre": ["T1033 System Owner/User Discovery", "T1087.001 Account Discovery: Local Account"],
  "questions_to_answer": [
    "Who and when? Is labadmin an admin who should be working at this time?",
    "Who started it? Check ParentImage, and the parent of that parent.",
    "Has this happened before? Same user, same host, last 30 days?"
  ],
  "recommendation": "Investigate the steps outlined in the playbook to determine the cause of this alert."
}
```

| | Without playbook | With playbook |
| --- | --- | --- |
| Summary | Repeats the alert name | Says who, what and where |
| Evidence | none | 4 correct facts, including the full process chain |
| MITRE | none | T1033 + T1087.001, both correct (taken from the playbook) |
| Next questions | none | 3 of the 5 playbook triage steps |
| Severity | Medium | Medium, which matches the playbook: admin + normal parent, but "what happened next" not checked yet |
| Recommendation | vague | still vague |

**Checked 2026-12-19, fixed:** with the version 2 rules (rule 6: "go through EVERY numbered step"), the report for card #55 listed all 4 triage steps of its playbook, in order.

~~**Still to improve:** it skipped triage steps 4 and 5 (what happened after the alert, other alerts on the host), the most important ones for spotting a real attack, and the recommendation points back at the playbook instead of naming the next action. Next: tighten the instructions (list every open playbook step; recommendation must be one concrete action).~~

### Third triage: version 2 instructions (system rules + JSON schema)

Better: listed **all 5** triage steps, and gave a concrete recommendation (*"Look at win-target for the next hour for new accounts (Security 4720) or users added to Administrators (4732)"*).

Worse, and **dangerous**:

- `severity: Low`, `decision: Close`, reason *"known admin, normal parent, nothing else happened"*. But the facts said **"Nothing else checked yet"**. The AI turned *unknown* into *nothing happened* and closed the alert while listing 5 open questions. This is how a real attack gets closed as harmless.
- `summary` contained only the word `evidence` (a broken field).
- The user name came out as `WIN-TARGET\` + an invisible control character: the backslash in `WIN-TARGET\labadmin` was mangled.

**Lessons**

1. Fixing one instruction can break another. Every prompt change must be re-tested.
2. **Instructions alone are not a safety control.** The app must enforce the important rules in code, after the AI answers:
   - if `questions_to_answer` is not empty, `decision` can never be `Close` (force `Need more data`);
   - severity can never be lower than the alert's own severity in Splunk;
   - a human always confirms any Close or Isolate.
3. Avoid backslashes in data sent to the model, or escape them carefully.

Version 3 of `test-playbook.sh` adds rule 8 (*unknown is not safe*) and rule 9 (summary must be a full sentence), and writes the user as `labadmin on WIN-TARGET`.

### Fourth triage: version 3 instructions (adds "unknown is not safe")

```json
{
  "severity": "Medium",
  "severity_reason": "Cannot tell yet who or why",
  "summary": "labadmin ran whoami.exe and wmic.exe on win-target at 21:35 on a weekday evening.",
  "evidence": [
    "User: labadmin on WIN-TARGET (admin)",
    "Tools within 10 minutes: whoami.exe, wmic.exe",
    "Commands: whoami; wmic useraccount get /ALL",
    "Process chain: powershell.exe -> cmd.exe -> whoami.exe and wmic.exe"
  ],
  "mitre": ["T1033", "T1087.001"],
  "questions_to_answer": [
    "Who and when? Is labadmin an admin who should be working at this time?",
    "Who started it? Check powershell.exe and its parent, and the parent of that parent.",
    "Has this happened before? Same user, same host, last 30 days.",
    "What happened next? Look 1 hour after the alert for new accounts, network connections, memory access to lsass.exe, or encoded PowerShell.",
    "Anything else on this host? Other triggered alerts in the last 24 hours."
  ],
  "recommendation": "Look for new accounts, network connections, memory access to lsass.exe, or encoded PowerShell on win-target between 21:35 and 22:35.",
  "decision": "Need more data"
}
```

**Result: correct and useful.** Medium with the right playbook rule, a full summary, all 5 open steps written for this alert, a recommendation with host, exact time window and what to look for, and `Need more data` instead of Close.

## Progress of the prompt

| Version | Severity / decision | Open steps | Recommendation | Verdict |
| --- | --- | --- | --- | --- |
| No playbook | Medium / – | 0 | vague | generic |
| Playbook, simple instructions | Medium / – | 3 of 5 | vague | better, incomplete |
| v2: system rules + schema | **Low / Close** | 5 of 5 | concrete | **unsafe** |
| v3: + "unknown is not safe" | Medium / Need more data | 5 of 5 | concrete, exact time window | **good** |

The code safety checks stay anyway: the same prompt can behave differently with another alert, another model version or a log line written to trick the AI.

## The triage app (FastAPI) on ai-mw

Code: `middleware/main.py`. Runs in a Python virtual environment in `~/triage-app` (not Docker, so the `ufw` firewall stays in charge).

```bash
cd ~/triage-app && source .venv/bin/activate
uvicorn main:app --host 192.168.50.20 --port 8000 --env-file .env --no-access-log
```

| Address | Method | What it does |
| --- | --- | --- |
| `/health` | GET | app is up + can reach Ollama + which models are loaded |
| `/webhook/splunk?token=...` | POST | receives a Splunk alert, saves it to `alerts/<time>.json` |
| `/docs` | GET | automatic test page (open through an SSH tunnel: `ssh -L 8000:127.0.0.1:8000 ai`) |

### Protecting the webhook

- **Shared secret:** a random 43-character token (`secrets.token_urlsafe(32)`) in `.env` (`chmod 600`, never committed; template in `middleware/.env.example`). Splunk's webhook cannot add headers, so the token goes in the address as `?token=`.
- **Safe comparison:** `secrets.compare_digest`, not `==`, so the check always takes the same time (no timing attack).
- **Tested:** no token → `401 Unauthorized`; correct token → saved.
- **Problem found:** Uvicorn's access log printed every address, **including the secret**. Logs get screenshotted, kept and forwarded to the SIEM, so a secret in a log is no longer secret. **Fix:** run with `--no-access-log`. The saved alert files are the app's record and do not contain the token.
- Small gotcha: shell variables like `TOKEN` only exist in the window where they were set. An empty variable sent no token and was (correctly) rejected.

### Opening the app to Splunk only

- ai-mw firewall: port 8000 allowed **only from the SIEM** (`ufw allow from 192.168.50.30 to any port 8000 proto tcp`), the old whole-lab rule deleted. New rule added before the old one was removed, so Splunk was never blocked.
- App listens on the lab card only: `--host 192.168.50.20` (never `0.0.0.0`, which would include the NAT card).
- **Tested:** from `siem`, `curl http://192.168.50.20:8000/health` → ok. From Kali → `exit code: 28` (timed out, dropped by the firewall).

### Problem: "no report appeared"

- After replaying an alert, `reports/` stayed empty for a few minutes, so the app looked broken.
- **Check:** ran the triage job in the foreground (`python -c "... main.triage_alert(p, 'manual1')"`). It finished with a good report, so the code was fine.
- **Real cause:** the AI needs about 2–3 minutes on the laptop CPU (`top` showed `llama-server` at about 400% CPU, all 4 cores). An earlier replay *had* written its report, 3 minutes later. We looked too early.
- **Also fixed:** `--reload` (a file watcher that restarts the app when code changes) used about 38% CPU all the time because it scanned the whole folder, including `.venv`. The app now runs **without `--reload`**; after changing `main.py`, stop it with Ctrl+C and start it again.

## Live end-to-end test (2026-11-27)

Atomic Red Team `T1033-1` run on win-target. Nobody touched anything after that.

| Time | Step | By |
| --- | --- | --- |
| 13:10:10 | `whoami` + `wmic useraccount get /ALL` on win-target | Atomic Red Team |
| 13:10 | Sysmon logs it, the Universal Forwarder sends it to Splunk | automatic |
| 13:20:01 | Scheduled alert (every 10 min) fires, webhook calls the app, alert saved | automatic |
| 13:23:19 | AI report written to `reports/20261127-132001.json` | automatic |

- **Time to detect:** about 10 minutes (the alert schedule). **Time to triage:** about 3 minutes (the AI on CPU).
- **Report:** severity Medium ("cannot tell yet who or why"), decision **Need more data**, MITRE T1033 + T1087.001, evidence only from the alert, all 5 playbook steps listed as open, one concrete recommendation (parent process of `whoami`/`wmic` between 13:10 and 13:11, plus checking for new admin accounts).
- **Safety rules:** `safety_changes` empty, so the AI followed the rules on its own and the code did not have to overrule it.
- Same input gave the same answer (`manual1`, the replay and the live run), because temperature is 0.
- Small flaw to fix: the open questions end with `:` because each playbook step continues with a search command.
- Side note: `quser` and `qwinsta` are missing on win-target (no Remote Desktop on this Windows edition), so the Atomic test ends with `Exit code: 1`. The detection still works because it needs only 2 different tools.

## Second live test: encoded PowerShell (2026-11-27)

New playbook `playbooks/T1059.001-encoded-powershell.md`, copied to ai-mw with `scp`. The T1059.001 alert got the same Webhook action as T1033 (URL copied from the T1033 alert, so the secret was never typed or shown).

| Time | Step |
| --- | --- |
| about 13:42 | Atomic `T1059.001-17` on win-target (`powershell.exe -e JgAgAC...`) |
| 13:50:00 | Splunk alert fires, webhook calls the app |
| 13:53:20 | AI report written to `reports/20261127-135000.json` |

- **Report:** severity **High** ("the decoded code has not been read yet"), decision **Need more data**, MITRE T1059.001 + T1027, recommendation: read Event 4104, then check network connections, new files, new accounts and `lsass.exe` access in the next hour.
- **The AI did not try to decode the Base64.** The playbook tells it the encoded text comes from the possible attacker, is unknown until a human reads Event 4104 and must never be followed. That protects against both guessing (hallucination) and hidden instructions (prompt injection).
- **Safety rules:** `safety_changes` empty, so the AI chose High by itself (the code minimum for this alert is High).
- **Flaw to fix:** Splunk sends `_time` as epoch seconds (`1795783307.091`). The AI copied that number into the summary and the recommendation, which a human cannot read. Fix: turn `_time` into a normal date and time in `build_facts` before the AI sees it.

## The app as a service (2026-11-27)

Service file: `middleware/triage-app.service`, installed on ai-mw in `/etc/systemd/system/`. Window 1 is no longer needed.

```bash
sudo cp ~/triage-app.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now triage-app      # start now and at every boot
systemctl status triage-app --no-pager      # is it running?
journalctl --unit triage-app --since "10 minutes ago" --no-pager   # its logs
sudo systemctl restart triage-app           # after changing main.py
```

| Setting | Why |
| --- | --- |
| `User=sabbir` | not root (least privilege) |
| `EnvironmentFile=.../.env` | the secret stays in `.env`, never in the service file |
| `After=network-online.target ollama.service` | start after the network and the AI |
| `Restart=on-failure`, `RestartSec=5` | restarts after a crash, and retries if the lab network card is not ready yet at boot |
| `ProtectSystem=strict`, `ProtectHome=read-only`, `ReadWritePaths=alerts reports` | the app can write only in its own two folders, even if it is tricked |
| `--no-access-log` | the secret in the webhook address never reaches the logs (checked in `journalctl`) |

**Tests:**
- Alert replayed through the webhook: alert saved and report written (`reports/20261127-140644.json`), so the write limits still allow what the app needs.
- `sudo reboot`: the app was `active (running)` again 18 seconds after boot without anyone starting it.
- Report files now get permissions `rw-r--r--` instead of `rw-rw-r--` (systemd's default file mask is stricter than the shell's). Harmless, slightly safer.

### Weakness found: a restart lost work in progress (fixed in Step AI-20)

The reboot happened while the AI was still working on an alert. The app waited for it, then systemd force-stopped it after 90 seconds (`State 'stop-sigterm' timed out. Killing.`). The alert was saved in `alerts/` but **no report was ever written**, and nothing said so.

**Fix:** the SQLite database below.

## Step AI-20: SQLite database, so no alert is lost (2026-11-27)

The app now keeps one row per alert in `~/triage-app/data/triage.db` (SQLite: a database in a single file, built into Python, no server). Code: `middleware/main.py`.

```
waiting  ->  running  ->  done
                      ->  failed
```

| When | What the app does |
| --- | --- |
| Alert arrives | saves `alerts/<stamp>.json`, writes a **waiting** row, puts it in the queue, answers Splunk at once |
| Worker starts on it | **running** |
| Report written | **done** (or **failed** if the AI broke), with severity, decision and a note |
| **App starts** | every row still **waiting** or **running** is queued again (running at startup = it was interrupted) |

- **One worker, one alert at a time:** the AI already uses all 4 CPU cores, so two at once would only make both slower.
- **Faster stop:** nothing to wait for any more (before: systemd waited 90 seconds and then force-killed the app).
- **Two alerts in the same second** no longer overwrite each other (`<stamp>_2`).
- **First start:** old files in `alerts/` were imported. With a report → **done**; without → **waiting**, then triaged.
- Service file: `ReadWritePaths` now also includes `data/`. The folder must exist before the app starts (`mkdir --parents data`).

Look inside (`sudo apt install --yes sqlite3` once):

```bash
sqlite3 -header -column data/triage.db "SELECT stamp, alert_name, status, severity, decision, note FROM alerts ORDER BY stamp;"
```

**Test (real, not planned):** while installing `sqlite3`, Ubuntu restarted `triage-app.service` by itself (a library it uses had been updated) in the middle of the import queue. After the restart the interrupted alert was picked up again. All 10 alerts ended **done**, including:
- `20261127-140137`, the alert lost in the reboot test, which finally got its report
- `20261125-134000` and `20261125-105818`, Tuesday's alerts that never had one
- the two `test with secret` webhook tests: `no playbook for this alert: AI not asked` (correct, the AI is never asked about unknown alerts)

**Next uses of the database:** IOC list and IP lookup results (Phase 6), AI decisions for the dashboard, case links to DFIR-IRIS (Phase 4).

## IP reputation lookup (2026-12-03)

Idea borrowed from MustafaS14/SOC_Automation_Bot. The triage app answers `GET /ip/<address>?token=<LOOKUP_TOKEN>`: is this public IP known to be bad?

- **Private and lab addresses are refused** (`ipaddress ... is_global` is false for 192.168.x.x, 10.x.x.x, 127.x.x.x, link-local, reserved): "never sent to outside services". A lookup tells the service which addresses you are interested in.
- **AbuseIPDB** (free: 1,000 checks a day) and **VirusTotal** (free: 4 a minute, 500 a day, personal use only) are asked **at the same time**. A missing key just skips that service.
- **Cached for 24 hours** in the SQLite database (`ip_checks` table), so the free quotas last; `&refresh=true` forces a new check. Failures ("unknown") are not cached.
- Own secret `LOOKUP_TOKEN` (random, written into `.env` without being shown), separate from the webhook secret. API keys in `.env` only.

| Verdict | Rule |
| --- | --- |
| malicious | AbuseIPDB score ≥ 50, or ≥ 3 VirusTotal vendors say malicious |
| suspicious | score ≥ 10, or ≥ 2 vendors malicious, or ≥ 2 suspicious |
| no known bad reputation | answered, nothing above (deliberately **not** "safe") |
| unknown | neither service answered |

**Tests (2026-12-03):**

| IP | Result | Lesson |
| --- | --- | --- |
| 192.168.50.10 | refused: private or lab address | lab addresses never leave |
| `PASTE_IP_HERE` | refused: not an IP address | input is checked |
| 8.8.8.8 (Google DNS) | first **suspicious**: 1 VirusTotal vendor (`Synthient`) flagged it | **false positive**: one vendor of ~90 can be wrong. Rule tuned to need 2 vendors; `flagged_by` now lists who flagged it, so a human can judge |
| 162.158.19.31 | no known bad reputation: 10 reports, score 0, ISP **Cloudflare** | shared infrastructure: attacks pass through it, blocking it would break normal websites. Check **who owns** an IP before blocking |
| 153.51.226.214 | **suspicious**: score 20, 6 reports, Venezuelan ISP | a middle case: worth a look, not proof |

Next: a Discord `/ip` command and the Splunk dashboard IP tab (Phase 6) will use this endpoint.
