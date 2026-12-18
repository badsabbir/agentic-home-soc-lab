# Lab startup script (Start-SocLab)

One double-click starts the whole lab and checks that it really works.
Files: `scripts/Start-SocLab.cmd` (double-click this) and `scripts/Start-SocLab.ps1` (the script, commented).
Built and tested 2026-12-08.

## How to use
- Start everything: double-click `scripts\Start-SocLab.cmd` (a cold start of 5 VMs takes ~10-15 min).
- Only check, start nothing (safe any time):
  `cd $HOME\Desktop\agentic-home-soc-lab\scripts` then `.\Start-SocLab.cmd -CheckOnly -NoBrowser`
- `-NoBrowser`: do not open Splunk, IRIS and Caldera at the end.
- The `.cmd` runs PowerShell with `-ExecutionPolicy Bypass` for that one run only (Windows blocks
  scripts by default; the computer-wide setting is not changed).
- Every run is saved in `scripts\logs\startup-<date>.log` (`*.log` is git-ignored, stays on the laptop).

## What it does
1. Starts the 5 VMs one by one, in the background (`vmrun ... start <vmx> nogui`), order
   siem -> ai-mw -> case-bot -> win-target -> kali, and waits until each answers on SSH (port 22)
   before the next. One by one because the laptop runs near 98% RAM. Skips VMs already running.
2. Starts Caldera on Kali if it is not running.
3. Checks: 5 VMs, Splunk website, triage app + local AI (`/health`), DFIR-IRIS, Discord bot
   (`systemctl is-active soc-bot`), Caldera, and win-target logs actually arriving in Splunk
   (sysmon + wineventlog, last 10 min). Each service gets a few minutes after a fresh boot.
4. ONE automatic fix only: if win-target's logs are not arriving, restart the Splunk forwarder on
   win-target once (the known recurring splunk-winevtlog problem), then check again.
   Everything else is reported with a hint, never guessed at.
5. "ALL SYSTEMS ONLINE" ONLY if every check passed. A check that cannot run is UNKNOWN and counts
   as a problem (unknown is not online - same rule as the dashboard status bar).

Security: no password in the script. The log check runs ON ai-mw with the read-only `svc_console`
account from `~/soc-console/.env`; it first checks Splunk's certificate fingerprint (pinned, see
docs/06) and feeds the password to curl through stdin, never on a command line.

## Lab settings used by the script
| VM | SSH name | IP | VM file |
|---|---|---|---|
| siem | `siem` | 192.168.50.30 | `D:\Ubuntu desktop\Ubuntu 64-bit.vmx` |
| ai-mw | `ai` | 192.168.50.20 | `C:\Users\bd_sa\VMware\Ubuntu 64-bit.vmx` |
| case-bot | `bot` | 192.168.50.40 | `D:\Ubuntu server\Ubuntu 64-bit.vmx` |
| win-target | `win` | 192.168.50.10 | `D:\Win10\Windows 10 x64.vmx` |
| kali (soc-attacker) | `kali` | 192.168.50.50 | `C:\Users\bd_sa\VMware\kali\Ubuntu 64-bit.vmx` |

- vmrun: `D:\Project Linux\vmrun.exe` (set in `$VmrunPath` at the top of the script).
- Found with: `Get-ChildItem -Path D:\, $HOME\VMware -Filter *.vmx -Recurse -ErrorAction SilentlyContinue | Select-String -Pattern '^displayName' | Select-Object Path, Line`
  (the `displayName` line in each .vmx is the name shown in VMware). `Windows Server 2019` on D: is NOT part of the lab and is left alone.
- Caldera: `/home/sabbir/caldera`, runs with its own virtual environment `~/caldera/.venv`
  (started as `.venv/bin/python server.py`), listens ONLY on `192.168.50.50` (ports 8888, 2222, 7010, 7012, 8022).

## SSH keys (set up 2026-12-08) - needed so the script never asks for passwords
- Laptop key: `ssh-keygen -t ed25519 -C "laptop-soclab"` -> `C:\Users\bd_sa\.ssh\id_ed25519` (+ `.pub`),
  fingerprint `SHA256:wlP9hL6ZSDW0baiBqYui3eyck5pfhfEAycvexkW6nrA`. Protected by a passphrase.
- Windows ssh-agent remembers the unlocked key, so the passphrase is typed once, not per connection
  (admin PowerShell): `Set-Service -Name ssh-agent -StartupType Automatic`, `Start-Service -Name ssh-agent`,
  then `ssh-add $HOME\.ssh\id_ed25519`.
- Linux VMs (siem, ai, bot, kali): public key appended to `~/.ssh/authorized_keys`
  (`mkdir --parents ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys`).
  `>>` adds; a single `>` would wipe existing keys.
- win-target: `labadmin` is an administrator, and Windows reads admin keys only from
  `C:\ProgramData\ssh\administrators_authorized_keys`, which must be locked to Administrators + SYSTEM:
  `icacls.exe <file> /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F'`
  (SIDs instead of names, so it works in any Windows language). `Add-Content` kept the bot's existing key.
- Test (never asks for a password, fails instead): `ssh -o BatchMode=yes <vm> hostname` -> siem, ai-mw,
  case-bot, soc-attacker, win-target. All OK.

## Problems found while building it (and the lessons)
1. **vmrun not where expected** - not in Program Files but in `D:\Project Linux\`. The first version only
   printed a message and skipped the VM start; that was easy to miss because the VMs were already running.
   Now a missing vmrun is a FAIL line in the summary.
2. **Caldera crashed: `ModuleNotFoundError: aiohttp_apispec`** - plain `python3` does not have Caldera's
   packages; they live in `~/caldera/.venv` (hidden folder, found with
   `find ~ -maxdepth 4 -path '*/bin/activate'`). Fix: start with `.venv/bin/python server.py`.
3. **zsh on Kali stops a whole command when one pattern matches nothing** ("no matches found"), so
   `ls ~/caldera/*venv* ...` checked nothing. `find` does not have this problem.
4. **Caldera check knocked on the wrong door** - it asked `127.0.0.1:8888`, but Caldera listens only on
   the lab address `192.168.50.50` (good security choice). Found with `ss --listening --tcp --numeric --processes`.
   curl's `000` means "could not connect at all".
5. **One stuck check froze the whole run (7+ min)** - fixed with a hard time limit on every SSH call
   (30 s, 60 s for the log search) plus `ServerAliveInterval`, so a frozen VM makes a check UNKNOWN
   instead of hanging the script.
6. **pgrep finds itself** - checking for `python3 server.py` would match the check's own command line.
   Trick: search for `python3? [s]erver.py` (the pattern does not match its own text).
7. **Windows PowerShell 5.1 mangles double quotes** passed to programs like ssh, so remote commands avoid
   them, and the bigger log-check script is sent through stdin instead.

## First results (2026-12-08, VMs already running)
Run 1 (`-CheckOnly`): 11/12 OK, Caldera FAIL (correct: check-only does not start it).
Runs 2-4: found and fixed problems 1, 2, 4, 5. Run 5: **ALL SYSTEMS ONLINE** (13/13).
~~Still to do: a cold start test~~ done the same day, see "Cold start test (2026-12-08)" below.
Observation: `wineventlog 0` in the last 10 min in every run (04:40-05:10) while sysmon flowed
(123-172). Possibly night-time quiet; if it also happens in the daytime, it is a lead for the
recurring forwarder problem.

## Cold start test (2026-12-08) - and the two problems it found

All 5 VMs off, double-click `Start-SocLab.cmd`, result: **ALL SYSTEMS ONLINE**. Two problems had to be
fixed first.

8. **`vmrun start <vmx> nogui` answers "Error: Unknown error"** on some VMs (case-bot, win-target, kali)
   even though the VM is fine. Starting the same VM with `gui` instead works every time. Fix: the script
   tries `nogui` first and, on that error, retries once with `gui`. Side effect: those VMs show their
   window - harmless, and it is still one double-click.
9. **"could not reach win-target over SSH" was really a timeout.** The real cause: after a reboot the
   `SplunkForwarder` service gets stuck in **StartPending** and Windows logs **event 7022**
   ("the service hung on starting"); minutes later it reaches Running on its own. The old script gave up
   and reported a dead VM. Fixes:
   - the script now tells "no answer in time" apart from "ssh refused" (two different causes, two
     different messages),
   - if the forwarder is StartPending it **waits** up to 300 s instead of restarting a service that is
     already starting,
   - the restart, when it is really needed, gets 180 s instead of the default 30 s.
   This is a second symptom of the known win-target forwarder problem; root cause still unknown.

Observation repeated in daylight: `wineventlog` is simply **low volume** (sometimes 0, once 4 events in
10 minutes) while `sysmon` flows normally. So 0 in a 10-minute window is not proof that the forwarder is
broken - only `_internal` going quiet is.

## Terminal tabs (added 2026-12-08)

When - and only when - every check passed, the script opens Windows Terminal with **6 tabs**: one SSH
session per VM (siem, ai-mw, case-bot, win-target, kali) and a sixth "laptop" tab that starts in the repo
folder. So the lab is ready to work in, not just running.
- Each VM tab ends with `exit 0`, otherwise a closed SSH session left a dead tab showing
  "exit code 0xffffffff".
- `-NoTerminals` skips the tabs; `-NoBrowser` skips opening Splunk/IRIS/Caldera/SOC Console.

## Shutdown script (Stop-SocLab)

`scripts\Stop-SocLab.cmd` - the mirror image, in reverse order (kali, win-target, case-bot, ai-mw, siem),
so the SIEM is the last one to go and keeps collecting until the end.
- Caldera is asked to stop first (a polite `SIGINT`, the same as Ctrl+C), then each VM gets
  `vmrun stop <vmx> soft`, which is "shut down properly", not "pull the plug".
- Windows fallback: if `vmrun stop soft` does not work on win-target, the script sends
  `Stop-Computer -Force` over SSH instead.
- It waits up to 180 s per VM and ends with **ALL LAB VMs ARE OFF** only when they really are.
- `-Force` does a hard stop, but only after typing YES in full.
- The terminal tabs close one by one as each VM goes off.
- Every run is written to `scripts\logs\shutdown-<date>.log` (the `logs` folder is in `.gitignore`).

## Questions answered along the way

- **Does VMware Workstation have to be open?** No. `vmrun` starts and stops the VMs on its own; the
  Workstation window is only a viewer.
- **What if I need the screen of one VM?** Open VMware Workstation and double-click that VM, or start it
  with `vmrun start "<path to .vmx>" gui`. The script's `nogui` only hides the window; the VM is the same.
