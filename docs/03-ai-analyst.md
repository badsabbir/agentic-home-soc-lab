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
