# Phase 4: Incident logbook (DFIR-IRIS) and Discord bot

Everything in this phase runs on **case-bot** (`192.168.50.40`, Ubuntu Server).

## Status (2026-11-27)

| Step | Status |
| --- | --- |
| 4A: case-bot ready (disk, memory, Docker) | Done |
| 4B: DFIR-IRIS v2.4.29 | Running, admin password changed, `triage-app` account created |
| 4C: triage app creates an IRIS alert | Done (2026-11-30) |
| 4D: Discord bot sends the alert | |
| 4E: Isolate / Dismiss buttons (a human decides) | |
| 4F: full test | |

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
