# Phase 4: Incident logbook (DFIR-IRIS) and Discord bot

Everything in this phase runs on **case-bot** (`192.168.50.40`, Ubuntu Server).

## Status (2026-11-27)

| Step | Status |
| --- | --- |
| 4A: case-bot ready (disk, memory, Docker) | Done |
| 4B: DFIR-IRIS v2.4.29 | Running, admin password changed. Next: account for the triage app |
| 4C: triage app creates an IRIS case | |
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
