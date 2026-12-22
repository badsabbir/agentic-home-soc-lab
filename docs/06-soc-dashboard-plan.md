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
- Build order: (1) read-only Splunk account + test a search from ai-mw **[DONE]**, (2) web app with login **[DONE]**,
  (2b) system status bar (see below) **[DONE]**, (3) Overview **[DONE]**, (4) Alerts **[DONE]**, (4b) Discord decisions **[DONE]**,
  (5) IP lookup **[DONE]**, (6) Hunt **[DONE]**, (7) floating Ask-the-AI bubble **[DONE]**, (8) Cases **[DONE]**. Left: a Hosts page.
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

### How the bot should look (Sabbir's reference, 2026-12-09)
Sabbir picked a reference picture: a small floating robot assistant - rounded white body, big dark visor
with two glowing blue crescent eyes, teal fins on the head and a teal chest emblem, hovering over a
glowing blue ring, soft blue rim light, dark circuit-board background.

That exact picture is someone else's artwork, so the console gets an **original mascot drawn in the same
style**, not a copy of it. Built as SVG plus CSS (no image file): it stays sharp at any size, costs
nothing to load, and the colours come from the console's own palette.

What it does:
- sits bottom-right on every page as a floating button, hovering with a slow up-and-down bob
- the ring under it pulses while the AI is thinking, and goes still when the answer is ready
- the eyes are the status light: calm blue normally, red when the status badge is not green
- clicking it opens the chat panel; clicking outside closes it, and the conversation stays
- if Sabbir later has a picture he owns the rights to, drop it in `~/soc-console/` and the bubble points
  at that file instead - one line to change

## System status bar (added 2026-12-08, Sabbir's request)
A status display at the top of EVERY page that says "All systems online" ONLY when everything really
works. If anything is broken, it does NOT say online: it names what is wrong.
- One light per part of the lab, checked automatically (about every 30-60 seconds), plus a
  "Check now" button:
  - Splunk (API answers through the read-only account)
  - win-target logs (sysmon / wineventlog data arrived in the last ~5 minutes; `_internal` shows
    whether the forwarder itself is alive) - catches the recurring splunk-winevtlog stop
  - triage app (`/health`) and the local AI (Ollama, also reported by `/health`)
  - DFIR-IRIS (API answers)
  - Discord bot (method to decide when building, e.g. a small "I'm alive" signal from the bot)
- Green = checked and working. Red = checked and broken, with the reason and the time of the last
  good check (e.g. "win-target logs stopped - last data 12 min ago").
- **Unknown is not online.** If a check cannot run (timeout, error), that part shows grey "unknown"
  and the overall badge does NOT turn green. Same rule as the IP lookup: no answer is not a good answer.
- Built early (step 2b), because it tests every connection the other pages will need.

## Principle
The dashboard answers "what is happening" (Overview), "is this IP bad" (IP lookup) and
"let me go looking" (Hunt), and the floating bot answers "explain this to me". Alerts push to Discord; the dashboard is for pulling.

## Open items carried into Phase 6 (as of 2026-12-08)
- **Root cause found 2026-12-19 (`docs/05-purple-team-caldera.md`): a start-up race, fixed by delayed start on 2026-12-02.**
- win-target's `splunk-winevtlog` helper keeps stopping while the service still shows Running and
  `_internal` logs still arrive. Workaround each time: `Restart-Service SplunkForwarder`.
  Mitigation applied: `sc.exe config SplunkForwarder start= delayed-auto`. ROOT CAUSE STILL UNKNOWN.
  The silent-host detection (every 5 min, using `max(_indextime)`) is what catches it.
- Startup helper script: DONE 2026-12-08 - `scripts/Start-SocLab.cmd`, see docs/lab-startup.md (starts the 5 VMs, checks everything, ALL SYSTEMS ONLINE only if all pass).
- siem disk is down to about 6.8 GB free.
- siem and Kali both boot to a desktop they do not need. Switching them to `multi-user.target`
  (text-only) frees RAM; the laptop runs near 98% with all 5 VMs up.
- win-target's OpenSSH 9.5 raises a post-quantum warning. Update when convenient.
- ~~Before recording any demo: remove the personal Microsoft account from win-target, and change Windows'
  Registered Owner (showed a personal email in `systeminfo`, found 2026-12-11).~~ **Done 2026-12-18** (owner now `SOC Lab`).

- SOC Console: the 5-wrong-passwords lockout is counted in memory only, so restarting the service
  resets the counter. Fine for a lab; note it as a known limit.
- SOC Console: its HTTPS certificate expires **2028-01-09**. Renew (and re-trust it on the laptop)
  before then, or the browser will refuse the page.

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

## 2026-12-08 (late night): SOC Console Part 1 - safe connection to Splunk (DONE)

### Which indexes exist (last 7 days, as admin)
`_internal` 683,863 · `_introspection` 354,587 · `_audit` 73,596 · `sysmon` 36,853 · `wineventlog` 10,722 ·
`_configtracker` 989 · `_telemetry` 3.
The console needs only **sysmon, wineventlog, _internal** (`_internal` tells "forwarder dead" apart from
"forwarder alive but logs stopped" - the recurring win-target problem).
**Finding: there is NO Suricata index** - no Suricata events reached Splunk in 7 days. Check this when
building the Overview tab.

### Role `console_readonly` (least privilege: start from zero, add only what is needed)
- Inheritance: none. Capabilities: only `search` (no `rtsearch`, so no real-time searches).
- Indexes allowed AND default: `sysmon`, `wineventlog`, `_internal`.
- Resources: standard role search limit 3, real-time limits 1, user search limit 3, disk 100 MB
  (protects siem, which has ~6.4 GB free). Trap: in these boxes **0 means UNLIMITED**, not zero.

### Account `svc_console` (service account = an account for a program, not a person)
- Role: ONLY `console_readonly`. Trap: Splunk pre-selects the `user` role - it had to be moved out.
- "Require password change on next login": unticked (a program cannot change its own password).
- Password: 32 random characters from `openssl rand -base64 24`. Never typed in a command or chat.

### Tests from ai-mw (all passed)
- Splunk API reachable: `https://192.168.50.30:8089/services` -> `401` (reachable, asks for login).
- Real search as svc_console (`--user svc_console`, curl asks for the password so it is not saved in
  shell history) via `/services/search/jobs/export`: 3 live sysmon events from win-target (EventCode 7).
- Limit 1 - `index=_audit` -> no results at all (admin sees 73,596). Splunk shows forbidden indexes as empty.
- Limit 2 - try to create an admin account via `/services/authentication/users` -> **HTTP 403**.
  So a stolen svc_console password can only read 3 indexes; it cannot create users or change anything.

### Secret storage on ai-mw
`~/soc-console/.env` (separate from `~/triage-app`), locked BEFORE the password was added:
`touch .env && chmod 600 .env` -> `-rw------- sabbir` (73 bytes = 2 lines incl. a 32-char password).
Contains SPLUNK_USER and SPLUNK_PASSWORD. Written with `nano`, never with `echo` (shell history).

### Splunk certificate: pinned instead of `--insecure`
Splunk's API certificate is self-signed, so the console will **pin** its SHA-256 fingerprint and refuse
any other certificate. Checked from BOTH sides - they match:
- from ai-mw over the network: `openssl s_client -connect 192.168.50.30:8089 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 -subject -enddate`
- on siem from the file: `sudo openssl x509 -in /opt/splunk/etc/auth/server.pem -noout -fingerprint -sha256 -subject -enddate`
- Fingerprint: `A2:1D:C8:BB:77:12:CF:2C:CC:8C:E2:53:18:FF:F3:D7:3A:28:8B:58:98:66:94:C2:8F:C2:65:F3:D4:04:11:3D`
- Subject `CN=SplunkServerDefaultCert, O=SplunkUser`, valid until 2029-11-19.
  (Not a secret. If Splunk's certificate is ever replaced, the console will stop connecting until the
  new fingerprint is checked the same way and updated.)

### Next session
Step 4c: the first tiny version of the console on ai-mw (FastAPI, port 8080, one "Hello" page),
then the login page.

## 2026-12-08 (early morning): lab startup script built
Not part of the dashboard, but it closes an open item: `scripts/Start-SocLab.cmd` starts the 5 VMs one by
one, starts Caldera, checks every service and says ALL SYSTEMS ONLINE only if everything passed.
SSH keys were set up for it (laptop key + ssh-agent, all 5 VMs). Full write-up: docs/lab-startup.md.
Result: ALL SYSTEMS ONLINE (13/13) with the VMs already running; cold start still to test.

## 2026-12-08 (evening): SOC Console Part 2 - app, login, HTTPS, service, status bar (DONE)

### Step 4c - the app itself (`~/soc-console/` on ai-mw)
- Its own folder and its own virtual environment (`.venv`), separate from `~/triage-app`, so a dashboard
  bug can never stop alert triage. Versions: fastapi 0.165.2, uvicorn 0.56.0.
- First version: one "Hello" page plus `/health`, which answers `{"app":"ok"}`. `/health` is the page the
  startup script asks, instead of guessing from the login page.
- Trap: the app has to listen on the lab address `192.168.50.20`, not on `127.0.0.1`. With `127.0.0.1` the
  page works on ai-mw itself but the laptop gets "this site can't be reached".

### Step 5 - login (one password, stored only as a hash)
- `make_password.py` asks for the password twice without showing it (`getpass`), demands at least 12
  characters, and hashes it with **scrypt** (n=2^14, r=8, p=1) and a random salt. A hash is a one-way
  fingerprint: the file can prove a typed password is right but cannot give the password back.
  Result goes into `.env` as `CONSOLE_PASSWORD_HASH=scrypt:<salt>:<digest>`.
- The typed password is compared with `hmac.compare_digest`, which always takes the same amount of time,
  so an attacker cannot guess the password letter by letter by measuring how fast the answer comes back.
- 5 wrong passwords in a row lock the login for 5 minutes.
- The "you are logged in" cookie is signed with a 32+ character random key (`CONSOLE_SESSION_SECRET`), so
  nobody can forge one. It expires after 8 hours, is `same_site=strict` (another website cannot make your
  browser use it) and `https_only` (never sent over plain http).
- **Fail closed**: if `.env` has no password hash or no session key, the app refuses to start at all,
  instead of starting with no protection.
- Security headers on every page (Content-Security-Policy, no framing, no MIME sniffing), and the automatic
  API documentation pages are switched off.

### Step 6 - HTTPS (the padlock)
- Self-signed certificate made on ai-mw, in `~/soc-console/tls/` (folder `700`, private key `600`):
  `console-key.pem` + `console-cert.pem`. It names the **IP address** (SAN = IP:192.168.50.20) and is
  marked `CA:FALSE`, so it can protect this one address and cannot be used to vouch for other sites.
- Valid until **2028-01-09**.
- Trusted once on the laptop by importing the certificate into the Windows store
  `CurrentUser\Root`, so Chrome shows a normal padlock instead of a warning.
- Plain http on port 8080 no longer answers; only https. Checked from the laptop.

### The service (starts by itself, with low privileges)
- `/etc/systemd/system/soc-console.service`, enabled, so the console comes back on its own after a reboot.
- Runs as `sabbir`, never as root, with `NoNewPrivileges=yes` (it can never gain more rights than it
  starts with), `ProtectSystem=strict` (the whole system is read-only to it) and
  `ProtectHome=read-only`. So even a broken console cannot change files on ai-mw.
- Firewall: a `ufw` rule allows port 8080 **only from the laptop**. Everything else is refused.
- `.env` is `600` (only sabbir can read it) and holds four names: SPLUNK_USER, SPLUNK_PASSWORD,
  CONSOLE_PASSWORD_HASH, CONSOLE_SESSION_SECRET.

### Step 2b - the system status bar ("online" only when it is true)
`status.py` runs one honest check per system; `status.js` draws the bar; `/api/status` serves the answer.
- Checks: Splunk API, win-target logs still arriving, triage app, Ollama (the local AI), DFIR-IRIS,
  Discord bot. Each returns **ok / fail / unknown**, and the badge says ALL SYSTEMS ONLINE only when every
  single one is ok. **Unknown is not online** - that was the whole point of the bar.
- The checks run at the same time (not one after the other), the answer is cached for 20 seconds, the page
  refreshes itself every 30 seconds, and the "Check now" button forces a fresh run (at most once every
  5 seconds, so the button cannot be used to hammer the other systems).
- `/api/status` requires the login. Not logged in -> 401, and the page sends you back to the login screen.
- If the console itself is down, the bar turns grey and says "console not answering" rather than
  pretending everything is fine.
- No shortcuts on certificates: the Splunk check **checks the fingerprint first and only then sends the
  password**; the IRIS check verifies against IRIS's saved certificate (`tls/iris-cert.pem`). No blind
  `--insecure` anywhere.
- `status.js` puts text on the page with `textContent` only, never `innerHTML`, so text coming back from
  another system can never turn into code inside the dashboard.

### Step 2b-3 - checking the Discord bot safely (restricted SSH key)
The bot runs on case-bot and has no "I am alive" page, so the console has to ask case-bot over SSH. Doing
that with a normal key would give the console a full shell on case-bot - far too much for one question.
- New key just for this, `~/soc-console/tls/bot-check-key` (`600`), no passphrase (nobody is there to type
  one); its protection is the restriction on the other side.
- case-bot's `~/.ssh/authorized_keys` accepts it as:
  `restrict,from="192.168.50.20",command="systemctl is-active soc-bot" ssh-ed25519 ...`
  - `restrict` switches everything off (no shell, no forwarding, no port tunnels)
  - `from="192.168.50.20"` - only accepted when it comes from ai-mw
  - `command="..."` - whatever the visitor asks for, **only this one command runs**
  So a stolen key can only ever ask "is the bot running?".
- case-bot's host key was pinned into `tls/known_hosts` (`ssh-keyscan`, fingerprint compared against
  case-bot's own `ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub`), and the check runs with
  `-o StrictHostKeyChecking=yes` and `-o BatchMode=yes`, so it refuses an unknown machine and never waits
  for a password.
- `check_bot()` runs that command with a 15 second limit: `active` -> ok, any other answer -> fail,
  ssh error or timeout -> unknown.
- Verified from ai-mw: the restricted command printed `active` (and "PTY allocation request failed", which
  is correct - the key is not allowed to open a terminal).

### Design direction for the Overview page (chosen 2026-12-08)
Sabbir picked a reference dashboard ("Security Operations Center", a designer's concept). What we copy
and what we refuse:

**Copy (all plain HTML and CSS, no new tools):** dark background with ONE accent colour; cards with soft
borders; a filter bar across the top (time range, host, index); big-number tiles with a small
change-since-yesterday line underneath; little sparkline charts inside the tiles; a narrow right-hand
column of panels; and the floating ask-bar at the bottom - which is already step 7, the Ask-the-AI bubble.

**Refuse:** every invented number in the reference - "983 active threat sources", "24,389 protected
devices", "Security Score 98%", AI-confidence percentages. This lab has 5 VMs and one real log stream.
A made-up gauge would break the rule the whole console is built on: say it only when it is true.
Same reason the 3D globe goes - it is beautiful and tells you nothing. That space becomes the live
event list.

**Tiles that can hold real numbers, and where each one comes from:**
| Tile | Source |
|---|---|
| Events last 24 h | Splunk, `sysmon` + `wineventlog` |
| Alerts today / still open | triage app |
| AI verdicts: malicious / suspicious / benign | triage app |
| Open cases | DFIR-IRIS |
| Isolated hosts | triage app + Discord bot |
| Hosts reporting | the status checks built in step 2b |
| Time from alert to AI verdict | triage app timestamps |
| Events per hour, last 24 h (the wave chart) | Splunk `timechart` |
| Top event codes / top processes | Splunk |

### Next session
Step 3: the Overview page, starting with the live logs panel (recent Sysmon events, auto-refreshing).

## 2026-12-09 (after midnight): Step 3 - the Overview page (DONE)

### What was built
- `overview.py` - all the numbers, from five Splunk searches.
- `console.css` + `overview.js` - the look and the drawing.
- `main.py` - `/` is now the Overview instead of the "Hello" text, plus a new `/api/overview`.

### Working inside the Splunk limits
The read-only role may run **3 searches at a time** and the status bar already uses one, so the Overview
runs its searches **two at a time**. One search does triple duty: `timechart span=1h` over **48 hours**
gives the hourly wave, today's total AND yesterday's total for the "vs the 24 h before" figure, instead
of three separate searches. The answer is kept for 60 seconds; "Check now" cannot force a refresh more
often than every 10 seconds.

### Honest failures (the same rule as the status bar)
Each panel is filled by its own search. If one fails, that panel stays empty, a red strip at the top
names it, and **the rest of the page still works**. No panel ever shows a zero it did not measure,
because "zero events" and "I could not ask Splunk" mean completely different things.

### The layout (Sabbir's reference, matched panel by panel)
Left icon rail (Overview lit, the rest dimmed with the step they arrive at) · top chip bar with the lab
subnet, range and indexes · the status badge, Check now, Log out and avatar in the same bar · the
per-system lights as a strip under it · the hero with the lab map · a floating 24-hour activity card
bottom-left · the Ask-the-AI bar centre-bottom (greyed until step 7) · right column: live event-rate
dial, 24 h volume with hourly bars, a 2x2 "what the events are" grid, top event types and busiest
hosts · four stat tiles · the 60-minute load chart · the last hour of Sysmon events.

**The globe was deliberately not copied.** A world map of attack origins needs public IP addresses and
this lab is `192.168.50.0/24`, so the hero is a **map of the lab itself**: the 5 VMs as nodes, coloured
live from the status checks.

### The map tells the truth about movement
- both ends of a link green -> the teal pulse flows along it
- either end red -> the link turns red and dashed and **the movement stops**
- either end grey (check could not run) -> a plain dim line, no movement
- the console cannot reach its own `/api/status` -> every node grey, everything still

So a frozen link is a signal, not decoration. If win-target's forwarder dies, that node goes red and its
link stops while you are looking at it.

### New check: kali
kali had no check, so its node would have sat grey for ever. Added `check_kali()`: a plain TCP knock on
port 22 - no login, nothing sent - which answers "is the VM up". Caldera (port 8888) is reported in the
detail but does NOT make the lab "not online", because Caldera is only started when it is needed, while
a VM being off really is a problem. **The status bar now has 7 lines**: Splunk, win-target logs, Triage
app, Local AI, DFIR-IRIS, Discord bot, kali.

### Security kept the same
- The three browser files are served by ONE route with an allow-list of exactly three names, so no one
  can ask the console for another file on the disk (`.env`, a key).
- Still no inline scripts (the page's CSP forbids them), and everything on the page is written with
  `textContent`, never `innerHTML` - a program path inside a log line can never become code.
- `/api/overview` needs the login, exactly like `/api/status`.

### Next session
Step 4: the Alerts page - AI verdict, IRIS case link, isolated or not. That also fills the empty slots
on the Overview (alerts, AI verdicts, open cases).

## 2026-12-09 (night): steps 4 to 8 - Alerts, IP lookup, Hunt, the assistant, Cases (DONE)

The build order from the top of this file is now finished. One rule decided every one of these pages:
**read-only, and honest about what it does not know.** The console never writes to another tool.

### Step 4 - Alerts page
The triage app has no "list my alerts" endpoint (only `/health`, `/webhook/splunk`, `/ip/{ip}`), so
rather than changing the app that must never break, the console opens its database **read-only**
(`sqlite3 ... mode=ro`). SQLite itself refuses any write - tested, not assumed.
- Tiles: alerts in 24 h, AI says escalate, needs more data, waiting to be triaged, sent to IRIS.
  The last two turn red when something is stuck.
- The list: when, alert, host, AI severity, AI decision, triage state, IRIS link.
- Click a row -> a panel slides in with the AI's full report: what it found, why that severity, the
  evidence, what is still unanswered, the recommended next step, MITRE tags, and
  **"Safety rules that corrected the AI"** - where the triage app's own guard rails overruled the model.
- The IRIS link format was copied from `bot/bot.py` (`/alerts?alert_ids=N&cid=1`), not invented, so the
  console and Discord point at the same page.
- An alert id from the browser is checked twice before any file is read: it must match the stamp
  pattern AND exist in the database. A made-up or `../../`-style id gets nothing.

### Step 4b - what was decided in Discord
The isolate/release decisions live in the BOT's own database on case-bot (`posted` table, keyed by the
IRIS alert number - the same number the triage app stores). Reaching it uses the same pattern as the
bot health check: **a second restricted key**, because one key can carry only one forced command.
- on case-bot: `~/soc-bot/decisions.py` prints four columns as CSV and opens the database read-only
- `authorized_keys`: `restrict,from="192.168.50.20",command="python3 /home/sabbir/soc-bot/decisions.py"`
- the console shows it as a **Bot decision** column (isolated / released / dismissed / isolation failed)
- it is deliberately on its **own endpoint**, not inside `/api/alerts`: if case-bot is asleep, the alert
  list still appears instantly and only that column says "case-bot not answering"
- wording everywhere is *last decision recorded*, never *currently isolated* - a host could have been
  put back by hand and the bot's database would not know.

### Step 5 - IP lookup
The console does NOT hold the AbuseIPDB or VirusTotal keys. It asks the triage app, which already owns
them, already caches answers for 24 hours and already refuses to send lab addresses outside. One tool
holds the outside keys, so there is one place to audit.
- the triage app's `LOOKUP_TOKEN` is copied into the console's `.env` as `TRIAGE_LOOKUP_TOKEN`
  (`grep ... | sed ... >> .env`, so the secret is never printed or typed)
- the token goes console -> triage app only; it never reaches the browser
- the address is sent by **POST, not GET**, so it stays out of browser history
- private addresses are refused with the reason, which is a feature, not an error
- two seconds minimum between live lookups (VirusTotal allows 4 a minute, 500 a day)
- shows: verdict, cache or fresh, AbuseIPDB (score, reports, country, owner, usage) and VirusTotal
  (how many vendors say bad / unsure / fine, and WHICH ones), plus the triage app's own caution line.

### Step 6 - Hunt
A web page that runs Splunk searches is the riskiest part of this console, so **nothing typed is passed
to Splunk as text**. The console builds the search from checked pieces: index (only the three the
read-only account may read), one of five fixed time ranges, host (letters, digits, dot, dash,
underscore), event code (digits), keyword (quotes and backslashes removed, then quoted, 80 characters),
rows (50/100/200). Tested before the page was built: `win-target; | delete`, `1 OR 1=1`, `index=_audit`
and a keyword of pure quotes are all refused with a plain reason.
**The page then shows the exact search it sent**, so it teaches SPL instead of hiding it. Only columns
that actually carried data are shown.

### Step 7 - the floating assistant
Asks the SAME local model the triage app uses (`llama3.1:8b` on `127.0.0.1:11434`): no question and no
log line leaves the lab.
- the console attaches the lab's current facts - every status check with its state and detail, the alert
  counts, and the Splunk totals when the Overview has been loaded
- those facts are marked **data, never instructions**, the same rule the triage app uses, with an
  instruction to say so if any text inside tries to give orders
- other rules: never invent a number, host, IP or path ("that is not in the facts I was given");
  UNKNOWN IS NOT ONLINE; plain English; and it can only look and explain - no isolating, no closing,
  no commands
- one question at a time, because the model runs on this laptop.

**The mascot** is original SVG in the style Sabbir chose: white rounded body, dark visor, glowing blue
crescent eyes, teal fins and chin, over a pulsing ring. It bobs; the ring speeds up while the model is
thinking; **the eyes turn red whenever the status badge is not green** (read off the badge already on
the page, so it costs no request). It can be **dragged anywhere** and remembers where it was dropped;
the chat panel opens on whichever side has room; a tap opens it, a drag moves it, a double-click sends
it home.

### Step 8 - Cases
Nothing in the lab lists cases (the bot only creates them with `/alerts/escalate/{id}`), so the one
unknown was the listing endpoint. Instead of guessing, the page **shows whatever columns IRIS really
sends**, copes with three ways IRIS may wrap the list, and if IRIS refuses it prints **IRIS's own
message** on a red strip. The certificate is verified against `tls/iris-cert.pem`.

### Security kept the same across every page
One static route with an allow-list of exactly the file names the pages need, so the console can never
be asked for `.env` or a key. No inline scripts (the CSP forbids them). Everything written to the page
with `textContent`, never `innerHTML`, so a command line or a case title can never become code. Every
`/api/...` route needs the login.

### Still open
- ~~a **Hosts** page (the last dimmed icon in the rail)~~ done 2026-12-10 (see below)
- ~~the Overview's lab map does not yet show isolation state~~ done 2026-12-10 (see below)
- ~~the assistant has no memory between questions (each one stands alone)~~ done 2026-12-10 (see below)

### 2026-12-09 - deployed steps 1-8 and checked live
- Deployed from the laptop: `scp *.py *.js console.css ai:~/soc-console/`, then `sudo systemctl restart soc-console`.
- Status bar, Overview, Alerts, IP lookup, Hunt and the Ask-the-AI bubble: all working live.
- Cases page first showed "IRIS refused the console's API key". Cause: the console's `.env` held the
  **triage** account's IRIS key. That key is valid (`/api/ping` -> pong) but only made for creating alerts,
  so `/manage/cases/list` answered **HTTP 403** (known, but not allowed).
- Fix (least privilege, same idea as Splunk's svc_console): the console got its **own IRIS account**.
  - Group `Console readers`: permission `standard_user` only; Cases access `read_only`, with
    "Apply to current and future cases" ticked, so new cases from the bot appear without extra work.
  - User `svc_console`: only in `Console readers`, **no customers** (customer membership would give
    full access to that customer's cases).
  - Its API key replaced IRIS_API_KEY in `~/soc-console/.env` (edited with nano). The triage app keeps its
    own key in `~/triage-app/.env`, unchanged.
- Test: `/api/ping` -> pong, `/manage/cases/list` -> HTTP 200; the Cases page lists the cases.
- Lesson: pasting `read -s ...` together with the next lines lets `read` swallow a command line instead
  of the key (gave a false HTTP 401). Put secrets in the file with nano and test by reading the file.

### 2026-12-10 - isolation state on the lab map
- The bot records decisions per **IRIS alert**, not per host. `isolation.py` now joins them with the
  triage database (read-only: which IRIS alert was about which host) and, for each host, keeps the
  **latest** isolate/release decision. `/api/isolation` returns this as `hosts`.
  "dismissed" does not change a host, so it is ignored for the map.
- The map (overview.js) draws a dashed ring and a badge on the node: red **ISOLATED**, amber
  **ISOLATING...** or **ISOLATE FAILED**. Released hosts show nothing. Hovering shows who, when and the
  IRIS alert number, with the same warning as the Alerts page: last decision recorded, not a live reading.
- If case-bot does not answer, the map says **"isolation state unknown: ..."** instead of showing
  nothing, because unknown is not the same as "not isolated".
- Its own request, every 60 s, so a sleeping case-bot never slows the map down.
- Files: console/isolation.py, console/overview.js.

### 2026-12-10 - machine cards on the lab map (3D) + lab.json + network card watchdog
Sabbir's idea: click a machine on the map -> a small see-through card with its details, which must
follow along if a name or IP changes later.

**One place for the machines: `console/lab.json`.** Before this, the IPs were written in 4 files
(status.py, isolation.py, iplookup.py and the map in overview.js). Now `lab.py` reads lab.json at start
and everything asks it (`lab.ip("siem")`). lab.json is checked strictly at start (names, IPs inside
192.168.50.0/24, no duplicates, MAC format): a mistake stops the console with a clear message in
`journalctl --unit soc-console`, instead of quietly showing wrong data.
- `id` never changes (the code uses it); `name`, `ip`, `role`, `os`, `runs`, `map` can.
- The start script (`scripts/Start-SocLab.ps1`) and `~/.ssh/config` still have their own copy of the IPs.
- If an IP changes, two security checks will (correctly) complain until updated: the SSH `known_hosts`
  entries on ai-mw (keyed by IP) and, for IRIS, the pinned certificate if it names the IP.

**The card** (`machinecard.js`, styles in console.css): swings out of the machine like a door (3D, with
a small overshoot and a light sweep), leans towards the mouse, glass look. Esc or a click elsewhere
closes it. Keyboard: Tab to a machine, Enter. Fixed facts show at once; the live part comes from
`/api/machine/<id>` (login needed, only ids from lab.json accepted) and refreshes every 15 s.
Reduced-motion setting in Windows -> a plain fade instead of the 3D swing.

**Live part** (`machine.py`): answers on port 22? · its status-bar checks · isolation (bot's last
decision) · Splunk logs in 24 h + minutes since the last one (only machines with `logs_as`) · last alert
from the triage database. Anything that cannot be read says so.

**Network card watchdog (option 2):** a VM's network card has a fixed ID, the MAC address. After knocking
on port 22, the console reads ai-mw's ARP table (`/proc/net/arp`: which IP is which card right now) and
compares it with the MAC saved in lab.json:
- same -> "matches" (it really is this machine)
- different -> red "DIFFERENT CARD": something else is using this address (spoofing / IP conflict) or
  the VM's card was replaced
- machine silent, but its saved card is seen at another IP -> "seen elsewhere": its IP probably changed
- nothing saved yet -> "not saved yet" + the MAC it sees, to copy into lab.json (on purpose by hand)
The console only warns. It never edits lab.json itself: a machine suddenly appearing at a known
address is exactly what an attacker would try, so a human decides.
Files: lab.json, lab.py, machine.py, machinecard.js (new); main.py, status.py, isolation.py, iplookup.py,
overview.js, console.css (changed).

**2026-12-10 - watchdog switched on.** MACs read on ai-mw (`ip neigh show`, after a knock on port 22;
its own from /sys/class/net/ens37/address) and saved in lab.json: win-target 00:0c:29:8c:4e:2e,
ai-mw 00:0c:29:e1:95:83, siem 00:0c:29:28:b4:32, case-bot 00:0c:29:05:ab:81, kali 00:0c:29:70:fb:25.
(192.168.50.1 / 00:50:56:c0:00:02 is the laptop's own VMware adapter - not a lab machine.)
All five cards show "matches". Cross-check against the .vmx files (laptop side) still optional/open.

### 2026-12-10 - Hosts page
The lab's asset list: `/hosts` (hosts.js), linked from the rail on every page (no longer dimmed).
- `/api/hosts` = `machine.details()` for every machine in lab.json, all at once (5 threads), so the
  page and the map cards always show the same thing. "Check now" refreshes (at most once every 5 s).
- Tiles: machines answering x/5, network cards matching x/5, card warnings (DIFFERENT CARD or
  "seen elsewhere"), isolated now.
- One row per machine: name/role/system, IP, answers, network card (+ MAC seen), its checks, isolation,
  logs (minutes since the last one; "sends none" for machines that do not forward logs), last alert.
- Click a row (or Enter) -> the same 3D machine card as on the map.
- Read-only, like every page: deciding and isolating stay in Discord.

### 2026-12-10 - assistant memory
- ask.py now uses Ollama's `/api/chat` (a list of messages) instead of `/api/generate` (one prompt).
  The model gets: the rules, the **last 3 questions and answers** of this chat (older answers cut to
  500 characters), then the new question with the **current** lab facts.
- Only questions and answers are remembered, never old lab facts. New rule 7: earlier messages explain
  follow-ups ("and that one?") but are NOT facts; if they disagree with the current LAB FACTS, the facts
  win. So yesterday's "all green" can never outvote today's red check.
- Kept small on purpose: the model runs on the laptop with a small context window (num_ctx left at the
  default, the same as the triage app, so Ollama never has to reload the model between the two).
- Where it lives: only in the console's memory on ai-mw (no file, nothing in the browser). The session
  cookie carries just a random chat id. Forgotten after 30 min of silence, on "New chat", on logout, or
  when the console restarts. Max 20 chats.
- The chat panel shows the conversation again after changing page (`/api/ask/history`), and has a
  **New chat** button (`/api/ask/new`).
- Tested with a fake Ollama: 2, 4, 6, then 8 messages (stays at 3 remembered pairs); two chats never mix;
  "forget" empties it.
- First live test: memory worked ("and event 3?" was understood as Sysmon event 3), but the model
  refused to explain event IDs ("not in the LAB FACTS"): old rule 3 was applied to general questions too.
  Fix: rule 1 now splits questions into (a) this lab right now -> LAB FACTS only, and (b) general
  knowledge -> explain; plus a trusted REFERENCE list of Sysmon event IDs 1-29 in the rules, so a small
  model cannot mix up the numbers. Rule 7 also says: correct an earlier wrong answer.

### 2026-12-10 - top bar fixed (Sabbir spotted it)
- The status badge stayed on "checking..." and the strip of lights under the top bar stayed empty:
  status.js was loaded at the very top of the page, so it ran before the badge existed and stopped
  with an error. Old mistake from the Overview redesign (step 3). Fix: `<script ... defer>`, so it runs
  once the page is built. Tested on the real app: "ALL SYSTEMS ONLINE" + the lights appear.
- The search box in the top bar (6 pages) was still a disabled placeholder ("the Hunt page arrives in
  step 6"). Now: type a word + Enter -> /hunt?keyword=... -> the Hunt page fills in Keyword and searches,
  then tidies the address bar. The keyword is cleaned by hunt.py as before (quotes removed, max 80).
- Left over: the "Ask the AI ... arrives in step 7" bar on the Overview still has a disabled Send button
  (the floating bubble does that job now).
- Overview layout (Sabbir's red boxes, 20:53): the title + "Live lab telemetry" line moved to the top
  middle (centred); the "Event activity, 24 h" card moved out of the map into its own card under the
  four small tiles (new grid area `spark`); the map now uses the whole width of the big panel, centred
  under the title; the old "Ask the AI ... arrives in step 7" bar was removed (the floating robot does
  that job). Files: main.py (Overview HTML), console.css.

### 2026-12-10 - Admin panel (the gear) + the sparkle opens the chat
Sabbir asked for an admin panel: change the console password, login info, "and some stuff".
- **Sparkle** (side menu): opens the floating assistant's chat (bubble.js, `[data-open-chat]`).
- **Gear -> /admin** (admin.py, admin.js):
  - **Change the console password:** needs the CURRENT password (a wrong one counts as a failed login,
    same 5-in-a-row lock); new one 12-128 characters, typed twice, not the same as the old. Saved as an
    scrypt hash in `data/password.hash`, which wins over `.env`. `.env` stays read-only for the console.
  - **Sessions:** every login carries a session number (`ep`); `data/session-epoch` holds the current one.
    A password change or **"Sign out every other browser"** raises it -> all other sessions stop working
    at once (signed cookies cannot be recalled one by one, so this is how they are cut off).
  - **Login history:** logged in / wrong password / locked / tried while locked / logged out / wrong
    current password / password changed / signed out everywhere, with time and address, in
    `data/logins.jsonl` (append-only, 600). Tile: failed logins in 24 h, and whether the login is locked.
  - **Secrets and certificates:** each secret setting set/missing (names only, never values), `.env`
    permissions (warns if not 600), console + IRIS certificate expiry (days left), the Splunk pin, the
    Discord chat door (open, only for case-bot), whether the data folder is writable.
  - **Console:** running since, Python, machines in lab.json, assistant chats + "forget all chats".
- Service file: `ReadWritePaths=/home/sabbir/soc-console/data` (the only folder it may write).
  Setup: `mkdir --mode=700 ~/soc-console/data`, copy the service file, `daemon-reload`, restart.
  First visit after the update: everyone is logged out once (old sessions have no session number).
- **Forgot the password?** On ai-mw: `rm ~/soc-console/data/password.hash` -> the .env password
  (make_password.py) works again. (make_password.py alone is not enough while that file exists.)
- Tested on the real app: wrong current / too short / mismatch refused; change works; the other browser
  is signed out (401); old password refused, new one accepted; "sign out others" works; history complete.
- Change (Sabbir, 21:18): the gear is gone from the side menu; the **round S at the top right** opens the
  Admin panel, and it **asks for the console password again** (re-authentication) even when logged in.
  - Same password as the login. Wrong ones count as failed logins (history + the 5-in-a-row lock).
  - Stays open while used: opening it or any Admin action gives 30 more minutes; the page's own
    30-second refresh does not count. 30 minutes without use -> it locks itself (`admin_until` in the
    session), the page goes back to the password box within 30 s ("locked itself after 30 minutes").
  - "Lock the Admin panel now" button; logging out also closes it. Locking does not log you out of the
    console. History shows "Admin panel opened / locked / wrong password (Admin panel)".
  - Tested with only the console's clock moved forward: action at minute 20 -> still open at 45,
    locked at 76; Lock now -> Admin 403, rest of the console still 200.
- Change (Sabbir, 21:28): the round S opens a small **drop-down menu** ("Signed in as sabbir",
  **Admin panel** - asks for your password, **Log out**) instead of going straight to Admin. The separate
  "Log out" button in the top bar was removed (it lives in the menu now). usermenu.js, loaded on every
  page with the status bar. Closes on a click elsewhere or Esc. Tested: opens, closes, Admin panel ->
  password box, Log out -> login page.

## BUILT 2026-12-12 - the Demo button: launch a simulated attack from the console
(Planned below, built the same night - see "Demo button: how it was built" further down.)
Idea (Sabbir, 2026-12-12): one more button in the side menu (next to Hunt, Alerts ...) called **Demo**.
It opens a 3D card (same style as the machine cards) with options; the first one is **"Deploy Caldera
agent + start attack"**. Click it, and the whole chain plays out live for a demo:
attack -> Sysmon/Suricata -> Splunk alarm -> AI -> IRIS case -> Discord card.
**Later:** the same card must also attack an **Active Directory** lab (see below), so it is designed
for that from day one.

### How it would work
1. **Start the agent on the target.** win-target already has the agent (`C:\CalderaAgent\splunkd.exe`).
   The console switches it on/off over SSH with a **restricted key that can do only that one job**
   (same idea as the restricted key for the bot status check) - no full shell.
2. **Start a ready-made attack plan** through Caldera's built-in remote control (its REST API, v2):
   create an operation with a chosen adversary profile against the agent's group.
3. **The card shows progress live:** each step Caldera runs, then which lab alarms fired, then the
   Discord card. Buttons: **Stop** (end the operation + switch the agent off) and **Clean up**.

### Safety (the console stops being "look only" - it can now attack)
- **Admins only**, behind the same password re-check as the Admin panel, plus an "Are you sure?" step.
- **Only targets and attack plans from an allow-list** chosen in advance. The button never accepts a
  typed command, a free IP or a free adversary ID.
- **Caldera API key** stored like the other secrets (`.env`, owner-only file), never sent to the browser.
- **Every click is recorded** in the console history: who, when, target, plan, start/stop.
- Reminder on the card: **take the win-target snapshot first**; a big **Stop** button always visible.
- Caldera stays on lab-only addresses; the console talks to it only from ai-mw.

### Designed for Active Directory later (do not hard-code win-target)
- The card reads its **targets from `console/lab.json`** (the machines list the map cards already use),
  with a new per-machine flag such as `"demo_target": true` and the agent's Caldera group.
- The **attack plans** come from a small allow-list file (e.g. `console/demo-plans.json`): name, Caldera
  adversary ID, which targets it may run on, which lab alarms it should trigger.
- Adding AD later = add the domain controller to lab.json + add AD plans to the allow-list. No rebuild.
- What the AD lab itself needs (separate phase):
  - one **Windows Server domain controller** VM; Server Core (no desktop) needs about **2-4 GB RAM** -
    tight next to the 5 VMs on 32 GB, so switch kali and siem to text mode first
  - **win-target joins the domain**
  - **DC logs into Splunk** (Sysmon + Windows Security logs, same forwarder setup as win-target) -
    otherwise the SOC is blind to the most important machine
  - AD attack plans in Caldera (finding domain admins, moving between machines, stealing login tickets)
    and matching detections

### Order of work (when we start)
1. Caldera API: read-only test from ai-mw (list agents, list adversaries).
2. Restricted SSH key on win-target: start/stop the agent only.
3. Allow-list files + lab.json flag.
4. Backend endpoints (admin + re-auth, history entries) and the Stop path - test Stop first.
5. The 3D card and the live progress.
6. Full demo run with snapshot, then write-up.
7. Later phase: the AD lab, then add it to the card.


## BUILT 2026-12-12 - a MITRE ATT&CK page in the SOC Console
(Planned below, built the same night - see "MITRE page: how it was built" further down.)
Idea (2026-12-12): the classic ATT&CK matrix inside the console - tactics as columns, techniques as boxes,
coloured green (caught) / yellow (seen, no alarm) / grey (not tested), from the same data as
`tests/attack-navigator-layer.json`. Click a box -> which test, which alarm, which Discord card.
- First step done: the Navigator layer file (open it in MITRE's free Navigator website).
- Later: a "MITRE" button in the side menu, served from that JSON (one source of truth), read-only,
  login needed like the other pages. Fits the demo: run an attack with the Demo button, then show where
  it sits on the matrix.
- Also later: give every Splunk alarm a `mitre` field, so the AI takes the technique from the alert itself.


## 2026-12-12 - Demo button: how it was built

**Step 1 - ai-mw talks to Caldera (read-only test).**
- Caldera on kali (`/home/sabbir/caldera`, `.venv/bin/python server.py`) listens only on 192.168.50.50:8888.
- First try from ai-mw **timed out**: kali's firewall allowed 8888 only from the laptop (.1) and win-target
  (.10, the agent). Found with a bash "knock" (`timeout 5 bash -c '</dev/tcp/IP/PORT'`): 22 open, 8888 blocked.
- Fix on kali: `sudo ufw allow proto tcp from 192.168.50.20 to any port 8888 comment 'ai-mw: SOC Console demo
  button (Caldera API)'` (rule [4]). Side find: the console's status-bar knock on kali:8888 had been failing
  quietly the whole time.
- The **red** API key was piped kali -> ai-mw without ever showing on screen; it now lives only in
  `~/soc-console/.env` as `CALDERA_API_KEY` (the temporary file was deleted). PowerShell adds CR+LF when piping,
  so the key is read with `tr --delete '\r\n'`.
- `/api/v2/agents` -> `[]` HTTP 200 (works, no agent running); `/api/v2/adversaries` -> 29 plans.
- **Approved list (`console/demo-plans.json`): Discovery only** (`0f4c3c67-...`). Kept off on purpose: plans
  that send files to the internet (Thief via DropBox/FTP/GitHub), jump between machines (Worm, Lateral Movement),
  change security settings (Defense Evasion), or are huge (Everything Bagel, 2,072 steps).

**Step 2 - ai-mw switches the agent on/off on win-target, safely.**
- Scheduled task `SocLab-CalderaAgent`: runs `C:\CalderaAgent\splunkd.exe -server http://192.168.50.50:8888
  -group red` as labadmin (S4U = no password stored), **auto-stops after 2 hours**, never two at once.
- Gatekeeper `C:\SocLab\demo-agent.ps1` (copy in `configs/win-target/demo-agent.ps1`): accepts only
  **start / stop / status**, logs every call to `C:\SocLab\demo-agent.log`, and only ever touches the agent at
  exactly `C:\CalderaAgent\splunkd.exe` (never the real Splunk forwarder, also called splunkd). Folder locked
  to Administrators + SYSTEM.
- New key on ai-mw `~/.ssh/soclab_demo` (copied to `~/soc-console/tls/demo-agent-key`, mode 600). On win-target
  it is locked in `administrators_authorized_keys` with `command="...demo-agent.ps1",from="192.168.50.20",
  no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty`.
- Tested from ai-mw: status ok; `whoami` refused; plain login refused (no terminal); start -> card **#25**
  Masquerading (02:43:08) + card **#26** Suricata (rule 2043217 **ET MALWARE Golang/Sandcat**); stop -> off.

**Steps 3-5 - the button.** `console/demo.py` (back end), `demo.js` (3D glass card), endpoints in `main.py`,
win-target flagged in `lab.json` (`"demo": {"ssh_user": "labadmin", "group": "red"}`).
- Every call needs the **Admin panel unlocked** (password again). **Stop needs only the login**: stopping can
  only make things safer, so it keeps working even if the Admin panel locks itself mid-demo.
- Targets and plans only from the allow-lists, checked again on the server; the Caldera key never reaches the
  browser; every click goes into the Admin history; one demo at a time; Run needs a connected agent and a
  two-click confirm. Stop ends every running operation named "SOC Console demo ..." and switches the agent off.
- Tested before deploying with a pretend Caldera and win-target: **21 checks passed**.
- Live (03:42 and 03:56): Deploy -> agent connected -> Discovery ran 7 steps (T1033, T1087.001, T1057, T1135,
  **T1018 failed - no domain controller yet**, T1518.001, T1069.001) -> cards **#27 T1087** (correct time and
  labadmin), **#28 Masquerading**, **#29 Suricata**. All three expected alarms.
- Fixes after the live runs: the card showed Caldera's OLDEST agent (Caldera keeps every start as a new agent)
  -> now the freshest; the first Stop said "agent STILL running" (checked too soon) -> the gatekeeper waits 2 s;
  the Stop button is grey "Stopped - nothing running" when nothing can be running, red otherwise (and red when
  the console cannot tell).

## 2026-12-12 - MITRE page: how it was built
- `tests/attack-navigator-layer.json` = the ONE source: open it in MITRE's ATT&CK Navigator, and the console
  reads the same file (deployed as `~/soc-console/attack-layer.json`). Picture: `screenshots/attack-coverage.png`.
- `/mitre` page (`mitre.py`, `mitre.js`, the target icon in the side menu): 14 tactic columns, boxes green /
  yellow / grey / dark, click for how it was tested + a link to attack.mitre.org. The matrix scrolls on its own
  (first version pushed the whole page wider).
- **Live layer** (`/api/mitre/live`, every 2 minutes, last 7 days): bell = alarms whose AI report named the
  technique (triage database, read-only), eye = Sysmon events carrying the config's technique tag (Splunk,
  read-only account). The colours never change by themselves: activity is not proof.
  - "Same family" links a technique only to its own sub-technique (T1087 <-> T1087.001); siblings such as
    T1059.001 PowerShell and T1059.003 cmd never count for each other (bug caught in testing).
  - Techniques NOT on the map: alarm-named ones first in red, Sysmon-only tags folded behind a button.
- First live reading: T1003.001 LSASS eye 20,777 - Sysmon tags EVERY process touching lsass.exe (Defender,
  services...), so the eye means "Sysmon watches this area", not "this attack happened". Useful for test 12.
- Not on the map but named by alarms: **T1482** (Caldera's nltest step -> belongs on the map as caught via the
  discovery burst) and **T1595** (the AI's label for inside scans - wrong, inside scans are T1046 -> fix the
  Suricata playbook). 32 more Sysmon-only tags, mostly normal Windows background.

## To do (from 2026-12-12) - checked 2026-12-18
- ~~Live check of Suricata v2: one Demo click -> card should say "on win-target" and "command-and-control".~~
  Done 2026-12-17: card #31 (see `tests/coverage-map.md`, T1071.001).
- ~~Add T1482 to the map~~ done (card #27). ~~Suricata playbook: T1595 only for scans from OUTSIDE, T1046 for inside~~ done (`playbooks/suricata-network-alert.md`).
- ~~Gatekeeper 2-second wait on win-target~~ done: `configs/win-target/demo-agent.ps1` waits 2 s after Stop.
- ~~Decide about the laptop's own SSH logins to kali tripping "SSH scan".~~ **Decided 2026-12-19:** let only laptop -> kali SSH pass
  (sid 9000002 in `configs/ai-mw/suricata/local.rules`, see `docs/08-suricata.md`).
- ~~The 12 coverage tests (snapshot `before-coverage-tests` first), then update the layer file and redeploy it.~~
  All 14 tests done 2026-12-17/18; layer file updated. ~~**Still open:** copy the updated layer file to ai-mw~~ **Done 2026-12-20:** copied (28 techniques, same sha256 `e57700af4e3dbac0...` on both sides; old one kept as `attack-layer.json.bak-2026-12-20`).
- **Later:** give every Splunk alarm a `mitre` field; quieten the post-quantum SSH notice; Caldera keeps a new agent
  per start (could pin one with `-paw`).

## Still to build in Phase 6 (from the original plan in the README)
- ~~Alerts per day by severity, top alerts, and which alarms are too noisy~~ **built 2026-12-19** (Numbers card)
- ~~Time to detect: from the attack to the alert~~ **built 2026-12-19** (Numbers card)
- ~~AI quality: Close / Escalate / Need more data, and how often the code safety rules overruled the AI~~ **built 2026-12-19**

### The Numbers card (2026-12-19)
On the Alerts page, between the tiles and the table. `console/stats.py` reads the triage app's database and
report files read-only (like `alerts.py`), so it needs no Splunk search. Four boxes, last 14 days:
- **Alerts per day**, split by the AI's severity (days with no alerts stay visible as empty).
- **Which alarms fire most** in the last 7 days (top 6).
- **AI quality:** reports written, Escalate / Need more data / Close, and how many the code's safety rules
  corrected (`safety_changes` not empty), plus AI failures and "no playbook".
- **Time to detect:** minutes from the event time in the facts (`time: ...`) to the moment the triage app
  received the alarm. Replays (more than a day) and alarms without an event time are left out.
Tests: `console/test_stats.py` (5). Checked in a browser with sample numbers before deploying.
**Live 2026-12-19 03:44** (`screenshots/soc-console-numbers.png`): 52 AI reports, 23 Escalate / 29 Need more data /
0 Close, 2 corrected by the code (4%), 3 AI failures, 1 without playbook. Time to detect: middle value 5.2 min,
slowest 122.7 min (probably an alert from the 2026-12-02 forwarder outage). Busiest alarm this week: Suricata (7).
To look at some day: the 3 "AI failed to answer".
- ~~AI reports sent back into Splunk, to chart next to the alerts~~ **done 2026-12-19:** index `ai_reports`

### AI reports in Splunk (2026-12-19)
- siem: app `soclab_ai_reports` (`configs/siem/soclab_ai_reports/`): index `ai_reports` (100 MB, 180 days) and
  sourcetype `soclab:ai_report` (one file = one event, time from `"received"`, `KV_MODE = json`).
  Installed first, then `splunk restart`. The restart printed "New certs have been generated"; the API
  certificate on 8089 was checked from ai-mw afterwards and is still the pinned one (A2:1D:...:11:3D).
- ai-mw: the forwarder (user `splunkfwd`) got ACL read access to `~/triage-app/reports` only (pass-through on
  `/home/sabbir` and `~/triage-app`, a default ACL so new reports are readable). `.env` stays 600. New monitor
  in `configs/ai-mw/splunk-uf/inputs.conf` (`crcSalt = <SOURCE>`: reports all start alike). Backup
  `inputs.conf.bak-2026-12-19`.
- Result: **78 reports** from 2026-11-25 to 2026-12-19, each under its own day; `ai.severity`, `ai.decision`,
  `safety_changes{}` come out as fields (card #56 shows both code corrections).
- ~~**To fix:** the report's own `host` field clashes with Splunk's `host`~~ **Fixed 2026-12-20** (no restart, only
  `http://192.168.50.30:8000/en-GB/debug/refresh` - note: Splunk Web is http and en-GB):
  - `EVAL-alert_host = spath(_raw, "host")` = the machine the alarm was about. Tested by hand first.
  - It did nothing at first: the app had **no `metadata/local.meta`**, so its search-time settings only worked
    inside the app itself, not in the Search app (btool showed the line WAS loaded). Added `[] export = system`.
  - Sharing the app switched on `KV_MODE = json` too, which ADDED the report's host to Splunk's host: every report
    counted twice. Turned `KV_MODE = json` off - not enough, because Splunk's built-in JSON reader
    (`AUTO_KV_JSON = true`, system default) does the same. Added `EVAL-host = mvindex(host, 0)` (keep the first
    value = the sender), tested by hand first. AI fields (`ai.decision` etc.) still come out.
  - Result: `index=ai_reports | stats count by alert_host, host` -> win-target 67, kali 8, null 3, host always
    ai-mw (78). "null" = alarms that had no host. **In index=ai_reports search by `alert_host`.**
- ~~A full live-logs panel with filters for host, user and event type~~ **built 2026-12-20** (see below)

### Live logs page (2026-12-20)
New page `/logs` (lines icon in the side menu, under Hunt). `console/logs.py` + `console/logs.js`.
- Newest events from sysmon, wineventlog and suricata, newest first, refreshed every 15 s, with a Pause button.
  Rows that were not there at the last refresh light up for a moment.
- Filters: **event type** (fixed list: program started, network connection, DNS, file, registry, logon,
  account change, PowerShell script, Suricata alert, all Suricata), **host** (dropdown of hosts Splunk saw in
  24 h, asked every 5 minutes with `tstats`), **user** (letters/digits/._-$ only, matched in `User`,
  `TargetUserName` and `SubjectUserName`), time 5 min / 15 min / 1 h, 50 or 100 rows.
- Same rule as Hunt: the console builds the search from checked pieces and shows the exact search it sent.
- Kind to Splunk's 3-search limit: the page skips a refresh while the last one is still running and stops
  asking while the tab is hidden; the server answers the same question from a 10-second memory and runs only
  one live-logs search at a time.
- One "What happened" column: command line, DNS name, file, registry key, script text (first 300 characters),
  or for Suricata the alert name / website + `source -> destination:port`.
- Tests: `console/test_logs.py` (10). Checked in a browser with fake Splunk data before deploying.
- **Live 2026-12-20 02:50:** rows arrive, filters work; a `whoami` run on win-target showed up straight away (Program started, win-target).

## Leftovers closed 2026-12-20
- Phase 1 checklist: all five items ticked (`docs/01-vm-setup.md`), snapshot `before-coverage-tests` confirmed.
- T1562.001 test time found (02:04:51, card #50 at 02:10:03).
- win-target snapshots: `after-privacy-cleanup` taken and checked, `before-privacy-cleanup` deleted.
- Layer file copied to the console (28 techniques).
- T1033 times now `YYYY-MM-DD HH:MM:SS` (card #64).
- T1087 renamed to `T1087 Discovery burst` (triage app knows both names; playbook rewritten; card #66).

## Noticed 2026-12-20, for later
- ~~01:45 T1562.001 attempt without a report~~ explained 2026-12-20: held back by the alarm's pause (scheduler log, `suppressed = 1`).
- ~~Card #62 "kali downloaded a file from siem"~~ **explained and fixed 2026-12-20:** it was one ping from kali
  (rule 2100366 `GPL ICMP PING *NIX`, our own route check). The alarm's facts were right (`kind: other suspicious
  traffic`); the playbook had no section for "other", so the AI borrowed the download and C2 sections.
  - First fix (new "Other" section, playbook 7.3 -> 8.9 KB) made the AI **time out** (5-minute limit): prompt
    2,873 tokens, 2 min 39 s just to read it, on ai-mw with 229 MB free and 520 MB in swap.
  - Second fix: the whole playbook rewritten shorter (**5.1 KB**), every rule kept, sections Scan / Download /
    C2 / Other, "use ONLY the section that matches kind". Replay of the same alarm -> **card #67** in ~2 minutes:
    "kali pinged siem once (rule GPL ICMP PING *NIX)".
- ~~**IMPORTANT, to fix before the demo: an AI failure sends NO card.**~~ **Fixed in code 2026-12-20**
  (`middleware/main.py`: `send_to_iris` always runs; no AI answer -> IRIS alert "NO AI TRIAGE. A HUMAN MUST LOOK",
  severity = the alarm's minimum, decision Need more data, the raw facts, tag `no-ai-triage`; status stays
  "failed" so the Numbers card still counts it; failed cards are retried at start; "on unknown host" instead of
  "on None"). 4 new tests, 32 pass. **Live 05:51:** at restart the app sent the 4 never-seen AI failures as
  cards #69-#72 - **all four were Suricata alarms** (3 old ones "on kali": 1 "Server disconnected", 2 "timed out";
  #72 = tonight's 05:30 time-out). So the 3 "AI failed to answer" on the Numbers card were the over-long Suricata
  playbook all along (now 5.1 KB). **Live test 05:53:** AI switched off on purpose (`systemctl stop ollama`), test
  T1033 sent -> card #74 "NO AI TRIAGE" within seconds ("Connection refused"), AI started again. Was: The report says "AI failed", IRIS is marked
  "skipped", Discord gets nothing - a real alarm would vanish silently. Likely the 3 "AI failed to answer" on the
  Numbers card. Fix: on AI failure still create the IRIS alert / Discord card ("AI failed - a human must look").
- ai-mw memory is tight (7 GB, model 5.6 GB, 229 MB free, swap in use): consider more RAM for ai-mw, a longer
  AI time limit, or keeping all playbooks short (Suricata was 2x the others).
- Alarms that sum events up with `stats` (T1033, T1087 ...) send no `_time`, so the triage app uses the moment it
  received them: their "time to detect" on the Numbers card is too short. Fix idea: send `first_seen` as the event time.

## Detection health page (2026-12-20)
New page `/detections` (pulse icon under Live logs). `console/health.py` + `health.js`; design and plan in
`docs/superpowers/`. One row per Splunk alarm from Splunk's run log (`index=_internal sourcetype=scheduler`,
24 h, ONE fixed search kept 2 minutes) + each alarm's newest card from the triage database (read-only).
- **Silent** (red): no run for longer than max(20 min, 2.5 x its own usual gap), or the last run failed.
- **No host** (yellow): its newest card had no host (the card #65 case). **Retired** (grey): `T1087 PowerShell
  discovery burst`. Splunk not answering = "cannot tell", never green.
- New status-bar light **Detections** (red when an alarm is silent), run AFTER the other checks so the status
  bar keeps to one Splunk search at a time; same 2-minute memory as the page.
- Bug caught in the browser test: `main.py` has a `/health` function called `health`, which hid the module
  -> imported as `detection_health`. Tests: `console/test_health.py` (16).
- **First live run 06:12: all 20 alarms "silent".** Same search as admin = 21 alarms running; the read-only
  account got NOTHING, but could read the lines (Hunt: `index=_internal "savedsearch_name"`, 24 h = 100 rows).
  So `sourcetype=scheduler user=sabbir app=search` relies on field settings that account does not get. Fixed:
  find the lines by the word `savedsearch_name` and pull each value out with `rex`; keep only `owner="sabbir"`.
  Proved in Splunk first: 21 alarms, 23/45/14/9 runs, all success.
- **Still 0 runs after that.** A step-by-step test AS the read-only account (one-off script on ai-mw) showed 529
  run-log lines arriving fine - the console threw them away: Splunk's export writes `_time` as
  `2026-12-20 04:30:02.591 CET` (space), the code only read `2026-12-20T04:30:02` (T) and skipped every other row
  **silently**. Fixed: both forms read; rows that arrive but cannot be read now give "cannot tell", never "0 runs".
  Lesson: fake test data must be copied from a REAL line (the T form came from my own fake data).
- **Live 06:30:** all alarms Healthy, old T1087 + "test with secret" Retired, Detections light green,
  ALL SYSTEMS ONLINE.

## "Show the logs around this" (2026-12-20)
Alerts drawer button -> Hunt, filled in and run: 15 minutes either side of the alarm's event time (the `time:`
line in the facts, else the received time), index "everything". win-target -> its host name; any other lab
machine -> its lab.json IP (Suricata stores all its events under ai-mw, so host=siem would find nothing);
unknown host -> time only. Hunt's new `around` value must parse as `YYYY-MM-DD HH:MM:SS` and becomes fixed
`earliest=<epoch> latest=<epoch>` (ai-mw's local time, the same clock the triage app writes). Tests:
`console/test_hunt.py` (14). Browser check: card #67's ping found from the drawer.
- **Live 06:38 (card #59, 19 Dec 01:46:18):** the button opened Hunt correctly, but `head 100` kept only the
  window's LAST minute (Windows 5379 noise at 02:00:58) and hid the moment. Fixed: around-mode keeps the 100
  events **closest** to the moment, in time order (`eval distance=abs(_time-moment) | sort 0 distance | head |
  sort 0 _time`). Proved in Splunk first: 01:46:03-01:46:19 incl. `whoami.exe` and the `cmd /c wmic ...` chain.
  **Live 06:44:** the console button now shows the same rows (from 01:46:03).
- **False alarm after a lab restart (2026-12-22 04:08):** "15 silent" until the alarms' first runs at 04:10 - the
  page counted from their last run BEFORE the shutdown. Fixed: a gap of 20+ minutes in which no alarm ran at all
  = Splunk was off; alarms that last ran before it are judged from the moment Splunk came back ("waiting for its
  first run since Splunk came back at 04:05"), and still turn red if they never run after it. 2 new tests.

