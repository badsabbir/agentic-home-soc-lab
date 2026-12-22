# Phase 4: Incident logbook (DFIR-IRIS) and Discord bot

Everything in this phase runs on **case-bot** (`192.168.50.40`, Ubuntu Server).

## Status (2026-12-02): Phase 4 complete

| Step | Status |
| --- | --- |
| 4A: case-bot ready (disk, memory, Docker) | Done |
| 4B: DFIR-IRIS v2.4.29 | Running, admin password changed, `triage-app` account created |
| 4C: triage app creates an IRIS alert | Done (2026-11-30), IRIS reachable only from the laptop and ai-mw |
| 4D: Discord bot sends the alert | Done (2026-12-02): runs as a service, full chain tested |
| 4E: Isolate / Dismiss buttons (a human decides) | Done (2026-12-02): Isolate and Release from Discord, checked on the host |
| 4F: full test | Done (2026-12-02) |

## 4A: Preparing case-bot

Starting point: 2 CPU cores, Docker 29.10.0 already installed and running, user `sabbir` in the `docker` group (and `lxd`), both of which mean full admin power on this machine.

### Problem: only half the disk was used

`df` showed `/` at 19 GB, but the virtual disk is 38 GB. The Ubuntu Server installer uses LVM (a layer that lets Linux grow disks later) and by default gives `/` only half of the space.

```bash
sudo vgs        # VFree 19.00g: half the pool was never used
sudo lvextend --resizefs --extents +100%FREE /dev/ubuntu-vg/ubuntu-lv
df --human-readable /    # 38G, 29G free
```

`--resizefs` grows the filesystem in the same step. Safe while running, no data touched.

### Problem: 4 GB of memory showed as 3.3 GB

Memory raised to 4096 MB in VMware (with a full power-off: VMware only applies memory changes then). Linux still showed 3.3 GB.

Cause: **kdump**, a tool that saves a crash dump if the Linux kernel crashes. Ubuntu reserves memory for it at startup:

```
crashkernel=2G-4G:320M,4G-32G:512M,...
crashkernel reserved: ... (512 MB)
```

A home lab never analyses kernel crash dumps, so the reservation was turned off:

```bash
sudo mv /etc/default/grub.d/kdump-tools.cfg /etc/default/grub.d/kdump-tools.cfg.disabled
sudo systemctl disable kdump-tools
sudo update-grub
sudo reboot
```

Result: **3.8 GB** total, 3.2 GB available. Renamed rather than deleted, so it can be undone (rename back, `sudo update-grub`, `sudo systemctl enable kdump-tools`).

The same reservation probably exists on the other Ubuntu VMs (`siem`, `ai-mw`). Check with `sudo dmesg | grep --ignore-case crashkernel`.

**Memory budget:** keep win-target and Kali off while installing IRIS; turn them on for the full test.

## 4B: Installing DFIR-IRIS v2.4.29

IRIS is shipped as Docker containers (5 parts: web app, worker, PostgreSQL database, RabbitMQ message queue, nginx web server). Version **v2.4.29** is the latest stable tag; the `master` branch is work in progress.

```bash
cd ~ && git clone https://github.com/dfir-iris/iris-web.git
cd iris-web && git checkout v2.4.29     # "detached HEAD" warning is normal
cp .env.model .env && chmod 600 .env
```

### Secrets without ever seeing them

The template has `__MUST_BE_CHANGED__` database passwords and **public example values** for the session key and password salt. All four were replaced with 64 random characters, written straight into `.env`:

```bash
for VAR in POSTGRES_PASSWORD POSTGRES_ADMIN_PASSWORD IRIS_SECRET_KEY IRIS_SECURITY_PASSWORD_SALT; do
  sed --in-place "s|^$VAR=.*|$VAR=$(openssl rand -hex 32)|" .env
done
```

Checked by counting and measuring, never printing: `grep --count MUST_BE_CHANGED .env` → 0; each value 64 characters.

The `IRIS_ADM_*` lines stay commented out, so IRIS creates `administrator` with a random password at first start and prints it once in the log (`docker compose logs app | grep --ignore-case "administrator password"`). Password changed at first login. The triage app will get its own account with fewer rights, not the admin API key.

```bash
docker compose pull            # about 2 GB of images
docker compose up --detach
docker compose ps              # 5 containers Up
```

`restart: always` in IRIS's setup means Docker starts IRIS again after every reboot.

### Problem: Docker opens ports past the firewall

`docker compose ps` showed nginx on `0.0.0.0:443` and `[::]:443`: every network card, including the NAT card. Docker writes its own firewall rules **before** ufw's, so a ufw rule cannot block a published Docker port. (This is also why the triage app runs in a venv, not Docker.)

**Fix:** publish the port on the lab address only, line 112 of `docker-compose.base.yml`:

```diff
-      - "${INTERFACE_HTTPS_PORT:-443}:${INTERFACE_HTTPS_PORT:-443}"
+      - "192.168.50.40:${INTERFACE_HTTPS_PORT:-443}:${INTERFACE_HTTPS_PORT:-443}"
```

After `docker compose up --detach`: `192.168.50.40:443->443/tcp` only. This is a local change to IRIS's file: check `git diff` again after any IRIS upgrade.

### First login

`https://192.168.50.40` from the laptop. The browser warns about the certificate because IRIS signed its own (**self-signed**): the connection is encrypted, but no trusted authority vouches for it. Expected in the lab. Logged in as `administrator`, password changed straight away.

### A separate account for the triage app (least privilege)

Design: the app creates an IRIS **alert** (the inbox), and a human escalates it to a **case** (an investigation). That matches how SOCs work and keeps "a human decides".

- Group `triage-app-group`: permissions **only** `alerts_read` and `alerts_write`
- User `triage-app`: member of that group, customer `IrisInitialClient` (IRIS needs both: alert rights *and* an assigned customer)
- API key copied from the user's **My settings**, never shown in chat
- If the key is stolen, the thief can only create and read alerts: no cases, users or settings

## 4C: Triage app to IRIS

Key added to ai-mw's `~/triage-app/.env` without showing it or saving it in the shell history:

```bash
read -r -s -p "Paste the IRIS API key, then press Enter: " IRIS_KEY; echo
printf 'IRIS_URL=https://192.168.50.40\nIRIS_API_KEY=%s\n' "$IRIS_KEY" >> .env
unset IRIS_KEY
grep --only-matching "^[A-Z_]*=" .env    # names only, never values
```

Test from ai-mw: `curl --insecure --header "Authorization: Bearer $IRIS_API_KEY" "$IRIS_URL/api/ping"` → `{"status": "success", "message": "pong"}`.

### Problem: IRIS's certificate (fixed 2026-11-30)

- `--insecure` accepts any certificate, so another lab machine could pretend to be IRIS (man-in-the-middle).
- IRIS uses `certificates/web_certificates/iris_dev_cert.pem` and `iris_dev_key.pem`, which **came with the GitHub download**. The private key is therefore public: anyone can impersonate this server or read its traffic. The key file is also readable by every user (`-rw-rw-r--`).
- Plan: make a new self-signed certificate for `192.168.50.40` with a new private key (readable only by its owner), restart nginx, copy the certificate (public part only) to ai-mw and let the app trust only that certificate.

### Fix: a new certificate and private key

```bash
cd ~/iris-web/certificates/web_certificates
mkdir --parents ~/iris-cert-backup && mv iris_dev_key.pem iris_dev_cert.pem ~/iris-cert-backup/
openssl req -x509 -newkey rsa:3072 -sha256 -days 825 -nodes \
  -keyout iris_lab_key.pem -out iris_lab_cert.pem \
  -subj "/CN=IRIS case-bot (lab)" -addext "subjectAltName=IP:192.168.50.40"
# in ~/iris-web/.env: KEY_FILENAME=iris_lab_key.pem, CERT_FILENAME=iris_lab_cert.pem
```

`subjectAltName=IP:192.168.50.40` is what clients check: "this certificate belongs to this address". Valid until about March 2029 (825 days): renew before then.

**Problem:** with `chmod 600` on the key, nginx crashed in a loop (`Restarting (1)`, log: `cannot load certificate key ... Permission denied`). Inside its container nginx runs as **uid 33 (`www-data`)**, not as `sabbir` (found with `docker run --rm --entrypoint id <nginx image>`).
**Fix:** owner stays `sabbir`, group becomes 33, only that group may read:

```bash
sudo chown sabbir:33 iris_lab_key.pem
chmod 640 iris_lab_key.pem      # -rw-r----- sabbir www-data
docker compose restart nginx    # Up (healthy)
```

**Trusting only this certificate on ai-mw:** the certificate (public part only, the key never leaves case-bot) was copied to `~/triage-app/iris-cert.pem` via the laptop with `scp`. Tests from ai-mw:

| Test | Result |
| --- | --- |
| `curl --cacert iris-cert.pem .../api/ping` | `pong` |
| `curl .../api/ping` (normal trust list, no `--insecure`) | refused: `self-signed certificate`. Good: the check is real. |

### The triage app creates IRIS alerts

Code: `middleware/main.py`. After every AI report the app calls `POST /alerts/add` with the `triage-app` key and `iris-cert.pem` as the only trusted certificate.

| IRIS field | Value |
| --- | --- |
| Title | `<alert name> on <host>` |
| Description | "AI TRIAGE SUGGESTION. A HUMAN DECIDES." + summary, severity and reason, next step, open questions, evidence, safety-rule changes |
| Severity | from the AI (Low 3, Medium 4, High 5) |
| Status | New |
| Event time | Splunk's `_time` turned from epoch seconds into a normal date |
| Tags | `ai-triage` + the MITRE IDs |
| Source content | the full Splunk alert and AI report (for the analyst) |

**Database:** new columns `iris_status` (`sent`, `failed`, `skipped`, `before-iris`) and `iris_alert_id`. If IRIS is down the row says `failed` and the app tries again at the next start. Alerts from before this step are marked `before-iris` and never sent, so old tests do not fill IRIS. Tested against a fake IRIS: down → `failed`, then up and restart → `sent`.

**First real alert (2026-11-30):** T1059.001 replay → IRIS alert **#1**, "T1059.001 ENCODED POWERSHELL ON WIN-TARGET", High, New, tags `ai-triage`, `T1059.001`, `T1027`, event time 27/11/2026 13:41:47.

**Two fixes after the first alert:**
- IRIS shows alert text as plain text, so the `**bold**` marks appeared literally. The description is now plain text.
- The AI still wrote the epoch time in its summary, because the facts it got still had `_time` as epoch. The facts now say `time: 2026-11-27 13:41:47`.

### Only the laptop and ai-mw may reach IRIS

Binding the port to `192.168.50.40` kept IRIS off the NAT card, but every lab machine (including Kali) could still open the login page, and ufw cannot block a Docker port. Docker checks its list **`DOCKER-USER`** before its own rules, so the guest list goes there.

Files: `configs/case-bot/iris-firewall.sh` (in `/usr/local/sbin/`) and `iris-firewall.service` (runs the script every time Docker starts, so the rules survive a reboot).

| # | Rule | Meaning |
| --- | --- | --- |
| 1 | `ens37`, port 443, from `192.168.50.1` → RETURN | laptop allowed |
| 2 | `ens37`, port 443, from `192.168.50.20` → RETURN | triage app allowed |
| 3 | `ens37`, port 443, anyone else → **DROP** | dropped without an answer |
| 4 | everything else → RETURN | Docker's own traffic untouched |

`--ctorigdstport 443` matches the port the visitor asked for, before Docker forwards it to the container.

**Tests:**

| From | Result |
| --- | --- |
| laptop browser | IRIS works |
| ai-mw | `302` (redirect to the login page): reachable |
| siem | `exit code: 28` (timed out): dropped |

Counters right after the tests: laptop 725 packets, ai-mw 12, **DROP 5** (siem's attempt).

## 4D: The Discord bot

**Design:** the bot runs on case-bot, asks IRIS every 30 seconds for **New** alerts tagged `ai-triage` and posts each one in `#alerts` with **Isolate** and **Dismiss** buttons.
- IRIS stays the source of truth: every decision is written back there.
- The bot only connects **out** (to Discord and to IRIS). Nothing connects in, so no port is opened.
- Messages are short (title, severity, AI decision, summary, next step, link to IRIS). Full logs never go through Discord's servers.
- Only the owner's Discord user ID counts. Other clicks get "not allowed" and are logged.
- Dismiss → IRIS alert **Closed** with a note. Isolate → asks again ("Yes, isolate" / "Cancel", visible only to the owner) → the alert is escalated to an IRIS **case**. The real network isolation comes in 4E.

Code: `bot/bot.py`, service `bot/soc-bot.service`, settings template `bot/.env.example`. On case-bot in `~/soc-bot`, with its own venv (`discord.py`, `httpx`), IRIS's certificate as `iris-cert.pem` and a small SQLite database in `data/` (the only folder the service may write).

**Discord setup:**
- Private server `SOC Lab`, channel `#alerts`, Developer Mode on (to copy IDs)
- Application `SOC Lab Bot`: **Public Bot off**, all privileged intents off, invited with only View Channels, Send Messages, Embed Links and Read Message History
- Problem: "Private application cannot have a default authorization link". Fix: **Installation → Install Link → None** first, then turn Public Bot off.
- Discord asks for multi-factor authentication before showing a bot token. The token was stored in a password manager, never in chat.

**IRIS:** a separate `discord-bot` account in `triage-app-group` (alerts only) with customer `IrisInitialClient`, so IRIS's history shows which account did what, and one leaked key can be replaced on its own.

### Installing and testing the bot (2026-12-02)

```bash
mkdir --parents ~/soc-bot/data && mv ~/bot.py ~/soc-bot/
cp ~/iris-web/certificates/web_certificates/iris_lab_cert.pem ~/soc-bot/iris-cert.pem
cd ~/soc-bot && python3 -m venv .venv && .venv/bin/pip install discord.py httpx
# .env written with read -s (secrets never shown), chmod 600; checked by length only:
# DISCORD_TOKEN 72 characters, IRIS_API_KEY 86 characters (IRIS keys are 64 random bytes in web-safe text)
```

**First run in the foreground:** the bot posted IRIS alerts #1 and #2 in `#alerts`.
- #1 showed "Not in the report" for summary and next step: it was created before the plain-text fix and still had `**Summary:**`. The bot does not guess when a line is missing.
- #2 was complete, with normal dates instead of epoch numbers.

| Test | Result |
| --- | --- |
| Dismiss on #1 | buttons removed, "Dismissed by ... at 18:03:29"; IRIS alert Closed with a note |
| Isolate on #2 | private "are you sure?" → Yes → IRIS **case #2** opened ("Host isolation is not connected yet") |
| Decided messages | no buttons left, so a decision cannot be made twice |

**As a service:** `sudo cp ~/soc-bot.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now soc-bot`. `active (running)`, 40.8 MB memory, `connected to Discord as SOC Lab Bot#3701`, and #1/#2 not posted again (remembered in `data/bot.db`). Logs: `journalctl --unit soc-bot`.

**Full chain (2026-12-02 ~18:12):** T1033 alert replayed to the triage app → AI report → IRIS alert #3 → Discord message with buttons, no manual step in between. Decision: **Dismiss**, because it was a known test run by the lab's own `labadmin` account.

## 4E: Real network isolation (2026-12-02)

### Design

- The bot reaches win-target over **SSH with its own key** (`~/soc-bot/ssh/isolation_key`, ed25519, created on case-bot; only the public half left the machine).
- On win-target the key sits in `C:\ProgramData\ssh\administrators_authorized_keys` with these options:

  ```
  from="192.168.50.40",command="powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\SOC\isolation.ps1",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty ssh-ed25519 AAAA... soc-bot isolation key
  ```

  `from=` makes the key useless from anywhere but case-bot. `command=` is a **forced command**: whatever is sent, only the script runs, and the sent word arrives as `SSH_ORIGINAL_COMMAND`. The `no-*` options stop it being used as a tunnel or a login.
- **The script** (`configs/win-target/isolation.ps1`, in `C:\SOC\`) accepts only `isolate`, `release` and `status`; anything else → `REFUSED`. Isolate switches the firewall back on (T1562.004) and adds 4 **block** rules in group `SOC-Isolation` (block beats allow, every network card): IPv4 out except siem, IPv4 in except case-bot, IPv6 both ways. It counts the rules before saying `ISOLATED`. Every call is logged to `C:\SOC\isolation.log`.
- **Emergency undo** without the bot: VMware console, admin PowerShell: `$env:SSH_ORIGINAL_COMMAND = 'release'; & C:\SOC\isolation.ps1`

### Security details

- **Host key checked by hand:** `ssh-keyscan` from case-bot and `ssh-keygen -l` on win-target both gave `SHA256:Ws7d3r54lD66fUyziYxxPfsAZhCZjkwYYblU823wSf4`, saved as the bot's only known host (`StrictHostKeyChecking=yes`). The first `ssh-keyscan` saved an empty file because win-target was still starting; `ssh-keygen` said "not a public key file".
- **Privilege escalation trap:** a new folder under `C:\` lets every logged-in user modify its files, and this script runs as admin. `C:\SOC` was locked to Administrators and SYSTEM only **before** the script was copied in:
  `icacls C:\SOC /inheritance:r /grant "*S-1-5-32-544:(OI)(CI)F" /grant "*S-1-5-18:(OI)(CI)F"`
- `administrators_authorized_keys` is locked the same way (Windows' SSH ignores it otherwise).
- case-bot's newer SSH warns that the connection does not use **post-quantum** key exchange (win-target has OpenSSH for Windows 9.5). Small risk in a closed lab; fix later by updating OpenSSH on win-target.

### Tests

| Test | Result |
| --- | --- |
| script `status` / `format c:` (on win-target) | `NOT-ISOLATED` / `REFUSED` |
| bot key `status` / `whoami` (from case-bot, no password) | `NOT-ISOLATED` / `REFUSED`: `whoami` never ran |
| `isolate` + `status` | `ISOLATED rules=4` twice: case-bot still reaches win-target |
| win-target → ai-mw:8000 | `TcpTestSucceeded : False` |
| ai-mw → win-target:22 | `timed out` |
| Sysmon events in Splunk **during** isolation | 29 events in 2 minutes, newest 20:17:19: Splunk keeps watching |
| `release` + `status` | `RELEASED`, `NOT-ISOLATED` |

### Problem found on the way: win-target was blind for 5 days

- Splunk's last Sysmon event from win-target was **27/11 22:42**. Sysmon and the forwarder were running, port 9997 was open, the forwarder's own health logs (`_internal`) were arriving, and its config was correct (`splunk btool inputs list --debug`).
- But the helper that reads the event logs, **`splunk-winevtlog`**, was not running, and nothing complained about it.
- **Fix:** `Restart-Service SplunkForwarder` → `splunk-winevtlog` started, 323 Sysmon and 29 Windows events within a minute.
- **Likely cause:** a start-up race; the forwarder starts before Windows' event log system is ready and never retries. **Prevention:** `sc.exe config SplunkForwarder start= delayed-auto` (Automatic, delayed start).
- **Lesson:** "the host is alive" is not "the host sends security logs". Five days of no detection and no alert. Stopping log collection is an attack technique (T1562.002). To do: a Splunk alert "no Sysmon from a host for 15 minutes" (Phase 6 health panel).
- Side finding: siem has only **6.8 GB free** of 30 GB (Splunk warns under 10 GB and stops storing under 5 GB). Splunk's own data is only 531 MB; most space is the Splunk installation and `/opt/splunk/var`. To do: give siem a bigger disk.

### The bot runs the isolation (2026-12-02)

`bot/bot.py` updated: an **allow list** (`win-target → 192.168.50.10` only; any other host → "can't isolate"), SSH with the bot's key and the checked host key, a `status` check after every isolate or release (the bot never says "isolated" without the host confirming), the result written to the IRIS alert note and a green **Release** button (also with "are you sure?"). If SSH fails (host off, wrong key, unknown fingerprint) Discord says **ISOLATION FAILED** and the IRIS case stays open for a human.

## 4F: Full test (2026-12-02)

T1033 alert replayed to the triage app → AI report → IRIS alert **#4** → Discord message (20:24) with Isolate and Dismiss.

| Time | Click | Result |
| --- | --- | --- |
| 20:36–20:37 | Isolate → Yes, isolate | "win-target is ISOLATED (checked). case #3 in IRIS." Message shows "Isolated by ... case #3" and a Release button |
| 20:37–20:38 | Release → Yes, release | "win-target is released (checked)." Message shows "Released by ..." and no buttons |

The whole design works end to end: **the AI suggests, the code checks, a human decides**, and every step is recorded in IRIS, Discord and the bot's log.

## Ideas borrowed from MustafaS14/SOC_Automation_Bot (2026-12-03)

That project is a Discord ChatOps bot for Microsoft Sentinel and Defender, driven by slash commands, with **no AI**. Five of its good ideas were added here one by one. (Idea 1, the IP reputation lookup, is in `docs/03-ai-analyst.md`.)

### Idea 2: audit log and `#soc-audit` channel

Every bot action is recorded twice:
- `~/soc-bot/data/audit.jsonl`: **JSON Lines**, one complete record per line, only ever appended (time, action, alert, who, result, host, detail)
- a message in the separate **`#soc-audit`** channel (`DISCORD_AUDIT_CHANNEL_ID` in `.env`). `#alerts` is where work happens and messages get edited; `#soc-audit` is a plain history nobody edits.

Recorded: posted, dismiss, isolate, release, cancel, refused clicks, expired confirmations and failures. If the channel post fails, the file is still written (the file is the record).

Test (alert #5): `posted` (01:20:44) → Isolate → Cancel → `cancel` (01:21:53) → Dismiss → `dismiss`, "alert closed in IRIS" (01:22:09), in both the file and the channel.

### Idea 3: permission levels from Discord roles

| Level | How | May |
| --- | --- | --- |
| owner | `DISCORD_OWNER_ID` | everything (break-glass) |
| responder | Discord role `DISCORD_ROLE_RESPONDER_ID` | Dismiss, Isolate, Release |
| analyst | Discord role `DISCORD_ROLE_ANALYST_ID` | Dismiss only |
| none | anyone else | nothing; refused and audited |

### Idea 4: confirmations expire and belong to one person

The "are you sure?" buttons now carry **who** asked and **when** (inside the button's ID). Only that person can confirm, and only within **60 seconds**; otherwise "Too late ... nothing changed". Both refusals are audited. (Discord's private "only you can see this" message already hides the buttons from others; this is a second lock.)

Tested with fake Discord clicks: analyst → Isolate refused; nobody → Dismiss refused; someone else's confirmation refused; a 2-minute-old confirmation expired; a responder's Isolate shows the confirmation.

Live test (alert #6, 2026-12-03): Isolate at about 01:46 → waited over 60 seconds → "Yes, isolate" → "Too late: confirmations expire after 60 seconds. Nothing changed." (01:47); win-target stayed online; then Dismiss (01:49:34). Roles `SOC Analyst` and `SOC Responder` created and set in `.env`; testing "Not allowed" needs a second Discord account (the owner may always do everything).

**Small mistake on the way:** the `.env` had `DISCORD_AUDIT_CHANNEL_ID` twice, the first still holding the placeholder `PASTE_ID_HERE` (it worked only because the last line wins). Removed with `grep --invert-match`. Lesson: replace placeholders before running a command.

### Idea 5: mock mode and automated tests (2026-12-03)

**Mock mode:** `AI_BACKEND=mock` in the triage app's `.env` → no AI is asked; a fixed answer labelled "MOCK MODE" is used. It deliberately says **Low / Close**, so the code safety rules visibly overrule it (Need more data, minimum severity). For demos and tests without the heavy AI model.

**Automated tests** (`pytest`), each in its own empty temporary folder, so real alerts, reports and databases are never touched; no Ollama, IRIS, Discord, win-target or internet needed:

- `middleware/test_main.py`, **20 tests**: webhook secret, safety rules overruling Low/Close, unknown alerts never sent to the AI, epoch time → date, interrupted alert picked up at start, 6 private/reserved addresses never sent outside, separate lookup token, 24-hour cache, 5 verdict cases (including the 8.8.8.8 false positive)
- `bot/test_bot.py`, **14 tests**: the four permission levels, analyst can't isolate, stranger can't dismiss, "are you sure?" first, only the asker can confirm, 60-second expiry, release only after isolation, unknown buttons ignored, only `win-target` may be isolated (never siem), SSH failure reported, audit file is valid JSON Lines

Run: `.venv/bin/python -m pytest -v test_main.py` on ai-mw, `.venv/bin/python -m pytest -v test_bot.py` on case-bot.
**Result in the lab:** 20 passed (0.68 s) and 14 passed (0.52 s). One harmless warning: FastAPI's test client will move to a newer HTTP library in a future version.

All five borrowed ideas are done.

### UX improvement: buttons grey out while an action runs (2026-12-07)

Sabbir's idea: instead of letting a second tap through and answering "already decided", the button should become un-clickable and say it is working. Prevent the mistake rather than report it.

Implemented in `bot/bot.py`:
- `working_view(label)` returns a single **disabled, greyed-out** button, e.g. "Isolating… in progress".
- On "Yes, isolate" / "Yes, release" the bot immediately:
  1. edits the confirmation popup to the greyed button (so Yes cannot be tapped twice), and
  2. calls `set_card_working()` to replace the alert card's Isolate/Dismiss buttons with the same greyed button.
- When the action finishes, the card is updated to its final state (Isolated + Release button, or the failure).
- `set_card_working()` is wrapped in try/except: it is only visual, the real protection stays the busy lock plus the early "isolating" decision.

So there is nothing left to tap twice. The "Already working…" and "Already decided…" replies remain as a safety net rather than something the analyst normally sees.

## 2026-12-22 - Every isolation must be cleared
Found in the final-demo rehearsal: the Demo attack makes several cards for win-target, and each card has its own
Isolate / Release. Before: Release on ONE card freed the machine while another card still said "Isolated".
Now (Sabbir's rule): the bot remembers which machine each Isolate cut off (new `host` column in `posted`, added
by itself at start). Release first looks for OTHER cards still holding that machine:
- others still holding -> this card becomes **"cleared"**, nothing is sent to win-target, the reply says
  "win-target stays ISOLATED: still held by card #72", the card shows "Cleared by ... (held by #72)";
- the last card -> the real release, checked as before ("released (checked)").
"cleared" is not "released", so the SOC Console's map keeps showing the machine as isolated until the last one.
Tests: 4 new in `bot/test_bot.py` (18 pass).
**Live 2026-12-22 04:50:** two T1087 test cards on win-target, both isolated; Release on the first -> "win-target
stays ISOLATED: still held by card #..."; Release on the second -> released (checked). Works.
