# Phase 6 plan: the custom SOC dashboard (not built yet)

A single Splunk dashboard that an analyst actually works from, instead of typing searches by hand.
Written down 2026-12-08. Nothing here is built yet - this is the shape to build.

## DECISION 2026-12-08: a separate dashboard, not inside Splunk (option B)
Sabbir chose to build the dashboard as its own web app ("SOC Console") instead of a Splunk dashboard.
Why: full design freedom, one screen for ALL tools (Splunk + AI verdicts + IRIS cases + isolation
status), a real floating "Ask the AI" bubble, and a stronger portfolio piece.
Accepted costs: more code to build, security is our job, free-form hunting is weaker than Splunk's own
search (Splunk stays one click away for deep digging).

How it will be built:
- Runs on **ai-mw (192.168.50.20)** as its OWN service on its own port (e.g. 8080), separate from the
  triage app (port 8000), so a dashboard bug can never stop alert triage. No new VM.
- Server side: Python + FastAPI (same as the triage app). Page side: HTML, CSS and JavaScript.
- Where the data comes from:
  - Splunk: through Splunk's REST API (port 8089) with a **read-only** Splunk account
  - triage app: AI reports, alert status, `/ip/{ip}` lookups, and later a new `/ask` endpoint
  - DFIR-IRIS: cases and alerts, through its API
- Security rules: login required; reachable only from the lab network; Splunk account can only read;
  all secrets in `.env` (never in the repo). Version 1 is **read-only**: isolate/release stay in
  Discord, so the dashboard cannot change anything.
- The tabs below (Overview, IP lookup, Hunt) stay the same idea, plus an **Alerts** page (AI verdict,
  IRIS case link, isolated or not) and the floating Ask-the-AI bubble on every page.
- Build order: (1) read-only Splunk account + test a search from ai-mw, (2) empty web app with login,
  (3) Overview, (4) Alerts, (5) IP lookup, (6) Hunt, (7) floating Ask-the-AI bubble.
- The Splunk app skeleton built earlier today (`splunk-app/soc_dashboard`) is no longer the main
  dashboard. Kept for now; decide later whether to keep it (e.g. for saved hunt searches) or remove it.

## Tab 1 - Overview
- Live logs panel (recent Sysmon / Suricata events, auto-refreshing)
- Alert counts: how many fired today, by detection name
- Host health: when each host last sent data (reuses the silent-host logic, which catches the
  recurring splunk-winevtlog failure on win-target)
- Deliberate empty space for panels Sabbir adds later

## Tab 2 - IP lookup
- A box to type an IP, and a Check button
- Calls the triage app's `/ip/{ip}` endpoint, which is ALREADY BUILT and tested:
  - AbuseIPDB (1,000 checks/day free) + VirusTotal (500/day, 4/min)
  - verdict: malicious / suspicious / clean, with `flagged_by` naming which vendors objected
  - refuses private and non-global addresses, 24h cache in the `ip_checks` table
  - uses its own LOOKUP_TOKEN, separate from the webhook secret
- Remember the 8.8.8.8 lesson: ONE vendor flagging something is usually a false positive, which is
  why the thresholds are >=2 VT vendors or an AbuseIPDB score of >=50, and why `flagged_by` is shown.
  A human reads the names and decides.

## Tab 3 - Hunt
Search the data on purpose, instead of waiting for an alert to fire. Hunting is how you find the
attack that no detection was written for yet.
- Enter a host, a user, or a process name, and a time range
- Show that thing's activity: processes it started, what started it, network connections, files created
- Starting points worth having as one-click searches:
  - all processes started by one parent (how the T1036.005 Caldera agent was spotted)
  - rare process names (seen on only one host, or only once)
  - PowerShell command lines, newest first
- Anything useful found here is a candidate for a NEW detection in detections/

## Floating "Ask the AI" bot (added 2026-12-08, Sabbir's request)
- A small chat button that floats in the bottom-right corner of every tab (Overview, IP lookup, Hunt).
  Click it and a chat box opens on top of the page; click again to close it.
- Type a question, press Ask -> the dashboard sends it to the local AI on ai-mw (through the triage
  app), and the answer shows in the bubble.
- One question, one answer (it does not remember earlier questions). The back-and-forth conversation
  stays in Discord (Phase 7).
- Same safety rules as Phase 5: answers only from real lab data, the code checks what the AI wrote,
  and the AI never takes actions (isolating a host stays a human button press).
- Needs a new endpoint in the triage app (e.g. `POST /ask`) with its own secret, like LOOKUP_TOKEN.
- In the separate dashboard this is a normal floating chat bubble (bottom-right), on every page.

## Principle
The dashboard answers "what is happening" (Overview), "is this IP bad" (IP lookup) and
"let me go looking" (Hunt), and the floating bot answers "explain this to me". Alerts push to Discord; the dashboard is for pulling.

## Open items carried into Phase 6 (as of 2026-12-08)
- win-target's `splunk-winevtlog` helper keeps stopping while the service still shows Running and
  `_internal` logs still arrive. Workaround each time: `Restart-Service SplunkForwarder`.
  Mitigation applied: `sc.exe config SplunkForwarder start= delayed-auto`. ROOT CAUSE STILL UNKNOWN.
  The silent-host detection (every 5 min, using `max(_indextime)`) is what catches it.
- Startup helper script: still to write. Auto-starting the VMs is deliberately deferred.
- siem disk is down to about 6.8 GB free.
- siem and Kali both boot to a desktop they do not need. Switching them to `multi-user.target`
  (text-only) frees RAM; the laptop runs near 98% with all 5 VMs up.
- win-target's OpenSSH 9.5 raises a post-quantum warning. Update when convenient.
- Before recording any demo: remove the `badsa` Microsoft account from win-target (real name).

## After everything else
A playable, video-game-style animated demo of the whole lab - every workstation and what happens on
it. Agreed to build this LAST, once the project itself is finished.

---

# Phase 6 progress log

## 2026-12-08 (night): first steps - checks, design choices, empty app with 3 tabs

### Step 1 - checks on siem (all passed)
- Splunk version: **10.6.2.5** -> Dashboard Studio (the modern dashboard editor) is fully supported.
- siem can reach the triage app: `curl --silent --show-error http://192.168.50.20:8000/health` ->
  `{"app":"ok","queued":0,"ollama":"ok","models":["llama3.1:8b"]}`. So the IP button can work.
- Disk on siem: **6.4 GB free** (30 GB disk, 78% used). Was ~6.8 GB a few days ago - keep watching.

### Design decisions
- The dashboard is a small **Splunk app called `soc_dashboard`**. Its menu gives the three tabs
  (Overview, IP lookup, Hunt) plus a normal Search tab. In Splunk 10 the menu shows as a sidebar on
  the left. The pages use Dashboard Studio (`<dashboard version="2">`).
- **IP "Check" button:** a dashboard cannot call the triage app by itself, so a small custom Splunk
  search command (e.g. `| ipcheck ip=8.8.8.8`, written in Python) will call `/ip/{ip}` and show the
  verdict + `flagged_by` as a table.
- **LOOKUP_TOKEN goes in Splunk's encrypted password store**, not in the search text (search text is
  saved in Splunk's search history). The command reads it from there.
- Watch out: `.gitignore` ignores any file with `token` in its name (`*token*`). Do not name the
  custom command's file with "token" in it, or it will silently never reach GitHub.
- **Do not use the green "Edit" button** on these pages. Splunk saves browser edits into a separate
  `local/` folder on siem, so the repo copy would quietly drift. All changes are made in the files.

### Step 2 - empty app built on siem (works)
Files in `/opt/splunk/etc/apps/soc_dashboard/default/`: `app.conf` (name/label), `data/ui/nav/default.xml`
(the menu), `data/ui/views/overview.xml`, `ip_lookup.xml`, `hunt.xml` (each a "Coming soon" page).
Owner copied from Splunk's own app: `sudo chown --recursive --reference=/opt/splunk/etc/apps/search ...`,
then `sudo /opt/splunk/bin/splunk restart`. Checked in the browser: SOC Dashboard app opens on
Overview, sidebar shows Overview / IP lookup / Hunt / Search.

### Step 3 - app saved into the repo
`scp -r siem:/opt/splunk/etc/apps/soc_dashboard .\splunk-app\` -> repo folder `splunk-app/soc_dashboard/`
(5 files). Checked they arrived before committing (Phase 5 lesson).

### A git finding (and how saving works from now on)
`git push` from the laptop was rejected. Cause: the **nightly auto-save scheduled task** had been
copying the laptop folder to GitHub (4 "Daily auto-save" commits), but never updated the laptop's own
git history, so the two did not know about each other. Comparison showed the laptop folder was the
newest, complete copy (GitHub had nothing the laptop lacked; 4 files were older on GitHub).
The auto-save had also not uploaded anything since 2026-12-03 (the laptop was not reachable at 22:00).
Decision:
- Nightly auto-save **turned off** (paused, not deleted).
- From now on, at the end of each session ("that's enough for today"), Claude updates the docs here
  and uploads the folder to GitHub with a meaningful commit message, after a secret check.
- No manual `git push` from the laptop (it would clash again). The real history lives on GitHub.

### Next session
Overview tab, starting with the live logs panel (recent Sysmon / Suricata events, auto-refreshing).
