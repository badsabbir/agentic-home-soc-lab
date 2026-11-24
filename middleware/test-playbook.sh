#!/usr/bin/env bash
# Ask the local AI for a triage report, using a playbook + alert facts.
# Run on ai-mw:  bash test-playbook.sh T1033-account-discovery.md
# Version 3: rules in a separate "system" message + JSON schema + "unknown is not safe" rule.
set -euo pipefail

PLAYBOOK_FILE="${1:-T1033-account-discovery.md}"

FACTS="Alert: T1033 Account discovery burst. Host: win-target. User: labadmin on WIN-TARGET (admin). Time: 21:35, a weekday evening. Tools within 10 minutes: whoami.exe, wmic.exe. Commands: whoami; wmic useraccount get /ALL. Process chain: powershell.exe -> cmd.exe -> whoami.exe and wmic.exe. Nothing else checked yet."

SYSTEM_RULES='You are a careful SOC L1 analyst. Follow these rules exactly:
1. Use ONLY the PLAYBOOK and the ALERT FACTS. Never use outside knowledge. If something is unknown, write "Not in the facts".
2. severity: choose Low, Medium or High using the playbook "Severity guide". severity_reason: one sentence that quotes which rule of the guide you applied.
3. evidence: every important fact from the ALERT FACTS, one per item.
4. mitre: the technique IDs listed in the playbook.
5. questions_to_answer: go through EVERY numbered step in the playbook "Triage steps" section, in order (1, 2, 3, 4, 5). Include each step that the ALERT FACTS do not already answer. Do not skip steps 4 and 5.
6. recommendation: ONE concrete next action an analyst can do now. Name the host, the time window and what to look for. Never write "follow the playbook" or "investigate the steps".
7. decision: one of "Close", "Escalate" or "Need more data", using the playbook "Decide" section.
8. UNKNOWN IS NOT SAFE. If a fact was not checked, it is unknown, not "nothing happened". While any triage step is still open, severity must NOT be Low and decision must NOT be Close.
9. summary: one full sentence saying who did what, on which host, and when.'

jq --null-input \
  --rawfile playbook "$PLAYBOOK_FILE" \
  --arg facts "$FACTS" \
  --arg rules "$SYSTEM_RULES" \
  '{
    model: "llama3.1:8b",
    system: $rules,
    prompt: ("PLAYBOOK:\n" + $playbook + "\n\nALERT FACTS:\n" + $facts),
    format: {
      type: "object",
      properties: {
        severity:            { type: "string", enum: ["Low", "Medium", "High"] },
        severity_reason:     { type: "string" },
        summary:             { type: "string" },
        evidence:            { type: "array", items: { type: "string" } },
        mitre:               { type: "array", items: { type: "string" } },
        questions_to_answer: { type: "array", items: { type: "string" } },
        recommendation:      { type: "string" },
        decision:            { type: "string", enum: ["Close", "Escalate", "Need more data"] }
      },
      required: ["severity", "severity_reason", "summary", "evidence", "mitre", "questions_to_answer", "recommendation", "decision"]
    },
    stream: false,
    options: { temperature: 0 }
  }' \
| curl --silent http://127.0.0.1:11434/api/generate --data @- \
| jq --raw-output '.response' | jq
