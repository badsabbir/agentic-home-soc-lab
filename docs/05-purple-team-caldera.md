# Phase 5: Purple teaming with Caldera

## 2026-12-04: Connected the new detections to the AI chain

Goal: make the two new Caldera detections (T1087 discovery burst, T1036.005 masquerading) flow through the full chain: Splunk alert -> triage app -> local AI -> IRIS -> Discord.

Done:
- Wrote two new playbooks: playbooks/T1087-powershell-discovery.md and playbooks/T1036.005-masquerading.md
- Added both alert names to ALERT_RULES in middleware/main.py (T1087 min Medium, T1036.005 min High)
- Re-ran the Caldera Discovery operation live. Both detection searches confirmed correct:
  - masquerading: found C:\CalderaAgent\splunkd.exe
  - discovery burst: win-target, 4 kinds (accounts, processes, shares, system-network)
- T1087 alert fired in Splunk at 15:50 (High). 

Problems found and lessons:
- The Splunk forwarder on win-target was silent again (splunk-winevtlog not running). Restart fixed it. This keeps recurring - root cause still to find. The silent-host alert caught it (good).
- T1087 fired before the webhook was added, so it did not reach the app that time.
- The two new playbook FILES were written to the repo via the bridge but had NOT synced to the laptop Desktop folder, so the first scp failed ("No such file or directory"). Had to re-push them through the bridge, then scp succeeded. Lesson: confirm files exist on the laptop before scp.
- Because the playbooks were missing on ai-mw, the app replied "no playbook for this alert: AI not asked" even though main.py knew the alert name. After copying all 4 playbooks, a test alert went to status=running (AI working).

Still to do next session:
- Confirm the T1087 test alert reached IRIS + Discord (was 'running' when we stopped).
- Confirm webhooks are fully saved on T1087 and T1036.005 (param.url present at lines 115/149 of savedsearches.conf - likely OK, -A30 earlier just didn't reach them because the T1087 search is long).
- ~~Re-run a live Caldera attack and watch the whole chain end to end with no manual steps.~~ Done 2026-12-07 (see below).
- ~~Investigate the recurring silent-forwarder root cause.~~ **Closed 2026-12-19, see "Root cause of the silent forwarder" below.**
- Later: switch siem + Kali to text-only boot to save RAM. **Still open.**

## Sabbir asked to discuss next time (2026-12-04)
- ~~Auto-start the VMs (so all 5 come up without starting each by hand)~~ done 2026-12-08: `scripts/Start-SocLab.cmd`
- ~~A startup/helper script~~ done 2026-12-08 (`docs/lab-startup.md`), including the forwarder wait/restart

## 2026-12-07: Full chain ran end to end (MILESTONE)

A live Caldera "Discovery" operation on win-target produced the complete loop with no manual steps:
- Splunk caught BOTH new detections: T1036.005 masquerading (splunkd.exe from C:\CalderaAgent) and T1087 PowerShell discovery burst
- The local AI triaged each correctly and DIFFERENTLY, straight from the playbooks:
  - #8 masquerading -> High / Escalate ("an attacker has masqueraded as the Splunk forwarder...")
  - #9 discovery   -> Medium / Need more data ("an unknown entity used PowerShell to discover accounts, processes, shares... starting from C:/CalderaAgent/splunkd.exe")
- Both became IRIS alerts (#8, #9) and Discord messages with Isolate/Dismiss
- Clicked Isolate on #8 -> win-target cut off from the network (except Splunk)

This is the whole project working: attacker acts -> lab detects -> AI explains -> human decides -> host isolated.

## Two bugs found during the live run (to fix)

### Bug 1: duplicate IRIS cases on fast repeat clicks
Isolate on #8 registered THREE times in a few seconds -> three IRIS cases (#4, #5, #6) for one alert, and isolate ran 3 times. The "already decided" check does not block a second click while the first is still processing.
Fix idea: set the decision to a "working" state immediately on first click (a lock), so later clicks get "already working on it / already decided".

### Bug 2: Release over SSH fails while the host is isolated
Clicking Release gave "RELEASE FAILED ... ssh: Connection to 192.168.50.10 port 22 timed out. Use the VMware console". Had to release from the VMware console (`$env:SSH_ORIGINAL_COMMAND='release'; & C:\SOC\isolation.ps1`).
Likely cause: the isolation firewall rule blocks OUTBOUND except to siem (192.168.50.30). When the bot SSHes in from case-bot, win-target's reply packets go back to case-bot (192.168.50.40), which the outbound rule blocks -> the SSH session cannot complete, so Release can never work remotely.
Fix idea: the isolation rules must also allow OUTBOUND to case-bot (192.168.50.40), so the bot's SSH (and the release command) can complete both ways. Update configs/win-target/isolation.ps1. Re-test: isolate, then Release from Discord should work without the console.
Note: the bot did the SAFE thing - it did NOT falsely claim success; it reported FAILED and pointed to the console fallback.

## 2026-12-07 (later): both bugs fixed

### Bug 2 fix (Release over SSH) - DONE and tested
Root cause confirmed: the isolation OUTBOUND rule allowed replies only to siem. The bot's SSH comes IN from case-bot (allowed inbound), but win-target's REPLY goes OUT to case-bot, which was blocked -> SSH timed out, so Release never completed remotely.
Fix: configs/win-target/isolation.ps1 now has Get-AllExceptTwo, and the outbound block allows BOTH siem (192.168.50.30) and case-bot (192.168.50.40). Inbound still allows case-bot only.
Test from case-bot: isolate -> ISOLATED rules=4; status -> ISOLATED; release -> RELEASED; status -> NOT-ISOLATED. Full cycle works remotely, no VMware console needed.

### Bug 1 fix (duplicate IRIS cases) - DONE and tested
bot/bot.py now has an in-memory lock (self.busy set). The state-changing actions (dismiss, confirmisolate, confirmrelease) add the alert_id to self.busy at the start and discard it in a finally. A second fast click while the first is still running gets "Already working on this alert, please wait." Tested with two near-simultaneous confirmisolate clicks: first runs, second is blocked.

## 2026-12-07 (final): both fixes deployed and confirmed live from Discord
- Bug 1 (duplicate cases): deployed bot.py. Isolate now records the decision as "isolating" the instant it starts (before the slow IRIS/SSH work), so a repeat click is caught by the "already decided" check; a concurrent click is caught by the in-memory busy lock. Live test: first click -> ONE case (#10); extra taps -> "Already decided: isolating by ...". One alert = one case.
- Bug 2 (Release over SSH): deployed isolation.ps1 (outbound now allows siem AND case-bot). Live test: Release from Discord -> "win-target is released (checked)", no console needed.
- Unit-tested before deploy: concurrent click -> "Already working...", sequential click -> "Already decided...", total IRIS cases = 1.

STATUS: the isolate/release feature is solid. The full purple-team loop works end to end: Caldera attack -> Splunk detection (T1087, T1036.005) -> local AI triage -> IRIS alert -> Discord card -> human Isolate/Release from phone, one alert = one case, isolate and release both work remotely.

## 2026-12-07 (evening): UX polish + a hallucination caught

### Greyed-out "in progress" buttons (Sabbir's idea) - DONE
Tapping "Yes, isolate" now instantly turns the button grey and un-clickable, labelled "Isolating… in progress", on BOTH the confirmation popup and the alert card. Same for release. When the action finishes, the button is cleared (view=None) so no stale grey button is left behind.
Live test: Isolate -> grey "Isolating… in progress" -> "win-target is ISOLATED (checked). case #13 in IRIS." (no leftover button) -> Release -> grey "Releasing… in progress" -> "released (checked)". ONE case per alert.
Principle: prevent the mistake instead of reporting it. The busy lock and the early "isolating" decision stay as the real protection underneath.

### Reusable test alerts (no more /tmp)
`/tmp` is wiped on every reboot, so the test JSON kept disappearing. Test alerts now live next to the app in `middleware/test-alerts/` (copied to `~/triage-app/test-alerts/`), with a helper script:
  ./send-test-alert.sh            # lists what is available
  ./send-test-alert.sh T1087      # sends that one
The script reads WEBHOOK_SECRET from .env and never prints it.

### FINDING: the AI invented a date (hallucination)
The T1036.005 triage said the agent ran "on 2023-02-20 14:30:00" and told the analyst to search "between 2023-02-20 14:30:00 and 2023-02-20 14:35:00". **That date was invented.** The test alert had no `_time` field, so instead of writing "Not in the facts" (system rule 1), the model filled the gap with a plausible-looking date.
Why it matters: an analyst following that advice would search the wrong year and find nothing. This is exactly the failure mode the grounding rules exist to prevent, and it shows a local 8B model will still break them sometimes.
Immediate fix: all test alerts now include a real `_time`, so the facts are complete.
Still to do (a real improvement, not just a test fix):
- Have the code CHECK the AI's output for dates/hosts/paths that do not appear in the facts, and flag or strip them (another code safety rule, like the severity/decision ones).
- Consider adding to the system rules: "Never write a date, time, host or path that is not in the ALERT FACTS."

## 2026-12-08 (night): the hallucination fixed, in three rounds

The invented date above is fixed. It took three rounds, and each round taught something, so all three are written down.

### Round 1: a code check + a hard rule
Two changes:
1. `find_invented_details(report, facts)` in main.py. It pulls every date (`YYYY-MM-DD`) and every IP address out of the AI's own text and compares them against the facts the AI was given. Anything the AI wrote that is NOT in the facts becomes a warning, appended to `safety_changes`, which already shows on the Discord card and in the IRIS case under "Changed by the code safety rules".
2. System rule 1b: *"NEVER write a date, time, IP address, host name or file path that does not appear in the ALERT FACTS. If the facts do not give a time, write 'time not in the facts' instead of guessing one."*

Offline test: run against the real bad report it printed `WARNING the AI wrote a date that is not in the facts: 2023-02-20`. Run against a correct report it printed nothing. It correctly did NOT flag `192.168.50.50`, because that IP really was in the facts. No false alarm.

### Round 2: the rule worked too well
Live test, card #15: the AI no longer invented a date - it wrote `time not in the facts` instead. But the facts DID contain `time: 2026-12-07 22:13:20`.
Cause: rule 1b led with "NEVER write a date" and handed the model a ready-made escape phrase. An 8B model obeys the loudest instruction, so it took the escape hatch even with the date in front of it. Pushing hard on one failure created a milder failure in the other direction.
Worth noting: refusing to answer is much better than inventing an answer, so this was the right direction to be wrong in. But it is still wrong.

### A debugging lesson: keep the input, not just the output
Working out round 2 meant reasoning backwards from the AI's text, because nothing recorded what the AI had actually been told. Fixed: every report now saves `facts_sent_to_ai`, the exact text handed to the model.
    cat "$(ls -t ~/triage-app/reports/*.json | head -1)" | jq '.facts_sent_to_ai, .ai.summary, .safety_changes'
That one line shows what the AI was told, what it answered, and whether the code objected. This is a real SOC habit - keep the evidence, not only the conclusion.

### Round 3: reword the rule, keep the guard
Rule 1b rewritten to lead with what to DO and to name the line to look at:
*"The ALERT FACTS usually include a line starting 'time:'. That line IS the event time, so copy it exactly. Copy IP addresses, host names and file paths from the ALERT FACTS exactly too. Never write one that does not appear there. Only when the ALERT FACTS have no line at all for a detail, write that it is not in the facts."*
Live test, card #18: summary reads *"on host win-target at 2026-12-07 22:13:20"* - the real time, copied from the facts - and `safety_changes` is empty, so the guard stayed quiet. Correct output, no false alarm.

### The principle this proves
The AI's instructions could be loosened safely BECAUSE a deterministic check sits behind them. Prompt wording is a suggestion to the model; `find_invented_details()` is a rule the model cannot break. The project's claim - the AI suggests, the code checks, a human decides - is what made this fixable instead of a guessing game about wording.

Three states of the same alert, for the record:
- card #14: invented `2023-02-20 14:30:00`   (no guard, no rule)
- card #15: `time not in the facts`          (guard + rule, rule too blunt)
- card #18: `2026-12-07 22:13:20`            (guard + reworded rule) <- correct

## Root cause of the silent forwarder (investigated 2026-12-19, from Splunk's own data)

The forwarder writes its own diary (`splunkd.log`) to Splunk's `_internal` index, so the whole history could be
read back without touching win-target. Four searches, last 30 days:

1. **Errors from `splunk-winevtlog`:** only on 2026-11-21 (set-up day): `errorCode=5` = access denied to the
   Sysmon log, fixed that day (forwarder added to the right groups). **No error at any later silence:** the
   reader stops quietly.
2. **Hours with the forwarder alive but 0 Sysmon received** (by `_indextime`, when Splunk RECEIVED it):
   only 2026-11-27 12:00 and 2026-12-02 18:00-19:00.
3. **Every forwarder start (`"Splunkd starting"`, 32 starts) and minutes until the first Sysmon was received**
   (`tstats min(_indextime)` with `_index_earliest` / `_index_latest`; measuring by `_time` showed 0.0 everywhere,
   because the catch-up sends old events with their original times):
   - 2026-11-21, 4 starts, 25-31 min: the access-denied set-up problem.
   - **2026-11-22 to 2026-12-02 18:40, 5 starts: 5, 13, 12, 28 and 91 minutes blind.**
   - **After 2026-12-02 21:00: about 20 starts, all with Sysmon within 3 minutes.**
4. **The 2026-12-04 "silent again":** nothing at all (not even the forwarder's diary) from 2026-12-03 23:30
   until 2026-12-04 15:42:59, when the forwarder started and sent 3,276 Sysmon events in its first minute.
   The VM / forwarder had simply not started yet; the reader did not break. (Sleep/wake guess ruled out.)

**Root cause:** a start-up race. The forwarder started before Windows' event log system was ready, and its
log reader never retried. **Fix (applied 2026-12-02):** `sc.exe config SplunkForwarder start= delayed-auto`.
Side effect: after a boot the service can hang in StartPending (event 7022) for minutes; `scripts/Start-SocLab.ps1`
waits for it and restarts the forwarder once if logs still do not arrive. **Safety net:** "Health - Host silent"
(every 5 min, 15 min threshold), re-tested 2026-12-19 02:15.
Limit: searches 2-3 use 1-hour boxes; a silence under an hour could hide in them, but the health alarm covers that.

