# Phase 3: The local AI analyst

## Status (2026-11-24)

| Step | Status |
| --- | --- |
| Ollama 0.40.18 installed on `ai-mw` (192.168.50.20) as a service, starts on boot | Done |
| Ollama listens on `127.0.0.1:11434` only (not reachable from other VMs) | Done, checked with `ss -tlnp` |
| Model `llama3.1:8b` (4.9 GB) downloaded | Done |
| Hallucination and grounding tests | Done (below) |
| FastAPI app that receives Splunk webhooks | Next |
| Playbooks the AI reads | Next |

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

**Still to improve:** it skipped triage steps 4 and 5 (what happened after the alert, other alerts on the host), the most important ones for spotting a real attack, and the recommendation points back at the playbook instead of naming the next action. Next: tighten the instructions (list every open playbook step; recommendation must be one concrete action).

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
uvicorn main:app --host 127.0.0.1 --port 8000 --env-file .env --reload --no-access-log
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
