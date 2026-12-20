# Detection health page - short design (2026-12-20)

**Why:** "is my alarm actually working?" On 2026-12-20 a cloned alarm ran fine but sent no facts (card #65), the
old one was already off, and nothing watched for discovery for ~20 minutes. The 01:45 T1562.001 question was
also answered by hand from Splunk's run log. This page does that check all the time.

**Goals:** one row per Splunk alarm: last run, worked or not, results, held back by its pause, last card sent,
24-hour counts; green / yellow / red; a status-bar light. **Non-goals:** editing alarms, Splunk changes, new
permissions. **Anti-goal:** a page that uses up Splunk's 3-search limit or shows green when it cannot tell.

**Approaches:**
1. Splunk REST list of saved searches - needs more rights for the read-only account and still misses private
   alarms. Rejected.
2. **Splunk run log** (`index=_internal sourcetype=scheduler user=sabbir app=search`, last 24 h, one search,
   kept 2 minutes) **+ the triage database** (read-only) for the last card of each alarm. **Chosen** (agreed).

**Rules:**
- Red "silent": no run for longer than max(20 min, 2.5 x the alarm's own usual gap between runs), or the
  last run did not succeed.
- Yellow "no host": the alarm's last card in the triage database had no host (card #65 case).
- Grey "retired": names in a RETIRED list in the code (now: `T1087 PowerShell discovery burst`).
- Unknown (grey, never green) when Splunk does not answer.
- Status bar: new light "Detections", red when any active alarm is red; uses the page's 2-minute memory.
- Page `/detections`, side-menu icon, same look and safety rules as Hunt / Live logs (textContent only, no
  user input reaches Splunk: the search is fixed).

**Left to the builder:** column wording, icon, exact layout.
