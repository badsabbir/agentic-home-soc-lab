# Agentic Home SOC Lab

**Agentic Home SOC Lab** is a small "security team in a box" that runs on one laptop. It **watches** a computer, **notices** when something suspicious happens, **explains** what it found with a local AI and lets a **human decide** whether to cut the computer off the network.

I built it to learn the work of a **SOC analyst** (the people in a Security Operations Center who watch for attacks and respond to them).

---

## The idea in one picture

Think of a shop with security cameras:

- **Cameras** record everything that happens → in this lab: **Sysmon** and **Suricata**
- **A control room** collects all the camera footage in one place → **Splunk**
- **An alarm** goes off when the footage shows something suspicious → **detection rules** in Splunk
- **An assistant** writes a short report about the alarm → **a local AI**
- **A logbook** keeps a record of every incident → **DFIR-IRIS**
- **A guard** gets a message on their phone and decides what to do → **Discord**, with an **Isolate** button
- **A practice burglar** tests whether the alarms really work → **Atomic Red Team** and **Caldera**

```mermaid
flowchart LR
    A[Practice attacks] --> B[Windows computer<br/>with Sysmon]
    A --> N[Network traffic<br/>watched by Suricata]
    B --> C[Splunk<br/>collects and searches logs]
    N --> C
    C --> S[SOC Console<br/>dashboard + chat]
    C -->|alarm| D[Small app<br/>adds context]
    D <--> E[Local AI<br/>writes the report]
    D --> F[DFIR-IRIS<br/>incident logbook]
    D --> G[Discord message]
    G -->|a person clicks Isolate| H[Computer cut off<br/>from the network]
```

**Safety rule:** the AI only writes reports. It can **never** press the Isolate button itself. A person always decides.

---

## What is finished

- [x] **Phase 1:** five virtual computers on their own private network
- [x] **Phase 2:** collecting logs
  - [x] Splunk installed and licensed
  - [x] Sysmon recording activity on the Windows computer
  - [x] Logs sent to Splunk automatically
  - [x] Suricata watching network traffic (done in Phase 8)
- [x] **Phase 3:** the local AI that writes reports
  - [x] Local AI installed (Ollama, model Llama 3.1 8B), reachable only from inside its own virtual computer
  - [x] Tested: wrong from memory, correct when given the facts, says "Not in the facts" when it doesn't know
  - [x] Playbooks the AI reads for each alert: 16 so far, one for every alarm (see `playbooks/`)
  - [x] Small app that receives Splunk alerts and asks the AI for a report
  - [x] Runs as a service: starts by itself, and a small database (SQLite) makes sure no alert is lost when it restarts
  - [x] **Live test passed (27 Nov 2026):** attack at 13:10, Splunk alert at 13:20, AI report at 13:23, with nobody touching anything
- [x] **Phase 4:** the incident logbook and the Discord Isolate button
  - [x] Incident logbook (DFIR-IRIS) installed, with its own certificate and reachable only from the laptop and the AI computer
  - [x] Every AI report becomes an IRIS alert automatically
  - [x] Discord bot posts each new alert with **Isolate** and **Dismiss** buttons; permission levels (owner, responder, analyst), "are you sure?" confirmations that expire after 60 seconds, and every action recorded in a `#soc-audit` channel and an audit file
  - [x] 34 automated tests check the safety promises in under a second, and a mock mode runs the app without the AI
  - [x] **Isolate** really cuts the computer off the network (except from Splunk), and **Release** undoes it; both checked on the computer itself
- [x] **Phase 5:** practice attacks and checking which ones the alarms miss (all 14 planned tests done 18 Dec 2026, see docs/05-purple-team-caldera.md and `tests/coverage-map.md`)
  - [x] Atomic Red Team tests T1033 and T1059.001, results in `tests/`
  - [x] Caldera "Discovery" attack: the tool-based alarm MISSED it, so a new behaviour-based alarm (T1087 PowerShell discovery burst) was built and caught it; a fake `splunkd.exe` in the wrong folder led to the T1036.005 masquerading alarm
  - [x] Full chain end to end (7 Dec 2026): attack -> Splunk -> AI -> IRIS -> Discord -> Isolate -> Release, with two bugs found and fixed on the way
  - [x] Network scan from kali caught by Suricata and triaged automatically (10 Dec 2026)
  - [x] The coverage map (`tests/coverage-map.md`) and an ATT&CK Navigator layer (`tests/attack-navigator-layer.json`): **27 techniques caught, 0 seen without an alarm, 1 could not run** (T1018, needs Active Directory)
  - [x] Discovery alarm rebuilt after live tests (PowerShell + cmd + WMIC; users / groups / credentials; sends the time and user to the AI) and Suricata alarm v2 (command-and-control vs scan, names the right machine) - 12 Dec 2026
  - [x] The remaining coverage tests (persistence, credential access, defence evasion, impact), 17-18 Dec 2026: 12 new alarms, each with its own playbook
  - [x] Alarm for clearing PowerShell history (T1070.003), 19 Dec 2026 (card #55)
  - [x] Alarm for download commands by Windows' own tools, also over HTTPS and from the internet (T1105), 19 Dec 2026 (card #57)
  - [x] T1082-27 live re-test (ten `wmic` questions, the Aurora Stealer pattern), 19 Dec 2026 (card #59)
  - [x] Silent-host alarm re-test (log sender stopped on win-target), 19 Dec 2026: fired at 02:15 (Splunk Triggered Alert)
  - [x] Root cause of win-target's silent forwarder: a start-up race, fixed by delayed start (2 Dec); no blind start since (checked 19 Dec)
  - [x] Silent-host alarm v2 (19 Dec 2026): now reaches Discord through the triage app (card #61), pause cut from 2 hours to 30 minutes
- [x] **Phase 6:** a custom SOC dashboard - built as its own web app, the **SOC Console** (see docs/06-soc-dashboard-plan.md)
  - [x] Login, HTTPS, status bar (ALL SYSTEMS ONLINE only when every check passes), Admin panel behind a password re-check
  - [x] Overview with a live lab map: click a machine for a 3D card with its details and a network-card (MAC) watchdog
  - [x] Alerts with the AI verdict and the decision taken in Discord, Cases from IRIS, Hosts, IP lookup, Hunt (Sysmon, Windows logs and Suricata)
  - [x] A floating AI assistant with short memory, read-only
  - [x] **Demo button** (12 Dec 2026): one click deploys the Caldera agent on win-target and runs an approved attack plan, with live progress and a Stop button. Admin only, allow-lists only, a locked one-job key on win-target, every click recorded. First runs set off all three expected alarms
  - [x] **MITRE ATT&CK page** (12 Dec 2026): the coverage as the ATT&CK matrix, plus an automatic live layer (alarms and Sysmon technique tags, last 7 days) that lists possible blind spots
  - All built by 20 Dec 2026 (live logs was the last one), including the original list below:
  - Alerts per day by severity, top alerts, and which detections are too noisy
  - Time to detect: from the attack to the alert
  - AI decisions (Close, Escalate, Need more data) and how often the code safety rules had to overrule the AI
  - Detection coverage: which MITRE ATT&CK techniques were tested, caught or missed
  - Health: is every virtual computer still sending logs? A silent computer is suspicious
  - The AI reports are sent back into Splunk so they can be charted next to the alerts
  - A live logs panel: the latest events from every virtual computer, with filters for host, user and event type (built and live 20 Dec 2026, see docs/06-soc-dashboard-plan.md)
  - An IP lookup tab: every outside IP address the lab talked to, with the host, first and last time seen and number of connections
    - A **Check** button next to each IP asks the triage app whether the address is known to be bad (the lookup itself is built and tested: see docs/03-ai-analyst.md)
    - It checks my own local blocklist first (free public lists such as abuse.ch, saved in the lab database), so it works offline
    - Then, only when I click, free online services: AbuseIPDB (1,000 checks a day) and VirusTotal (500 a day, 4 a minute, personal use only)
    - Results are saved so the same IP isn't checked twice in a day, and the AI can use them as facts in its report
    - Safety: private lab addresses (192.168.x.x, 10.x.x.x, 127.x.x.x) are never sent outside, and the API keys stay in `.env`, never in this repo
  - Free space for my own custom panels, added over time as the lab grows
- [x] **Phase 7:** chat with the bot in Discord (done 2026-12-10, see docs/07-discord-chat.md)
  - Just write to the bot in a private message ("new chat" makes it forget); `/ask` also works in the server
  - Ask questions like *"What else happened on win-target in the last hour?"*
  - The app looks up the real answer in Splunk first, then the AI explains it in plain words
  - Read-only: chat can never isolate a computer. That stays a button a person presses.
  - Only the lab owner can use it, and answers stay short because they pass through Discord's servers
- [x] **Phase 8:** Suricata, the network camera (2026-12-10, see docs/08-suricata.md)
  - Suricata 8 on ai-mw watches the traffic between all 5 machines (53,721 Emerging Threats rules)
  - Its alerts go to Splunk (`index=suricata`), one Splunk alert per attacker -> target pair, then the same chain: AI triage with its own playbook -> IRIS -> Discord
  - Tuned: known-harmless sources silenced per source only; the SOC Console's own kali check passed by a local rule
  - Found and fixed on the way: siem accepted "logs" from kali on port 9997 (now only win-target and ai-mw)
- [ ] **Final: the demo** (after everything else is finished)
  - Video-game style: the lab as a game world, the attacker as the enemy, the defences as guards and shields, and the viewer can play the analyst who decides
  - A short animated film (1–2 minutes): the attack travels across the five virtual computers, Splunk catches it, the AI triages it, IRIS opens a case and a human clicks Isolate in Discord
  - An interactive web page: click each computer to see what runs on it and which problems were solved
  - A real screen recording of a live attack, as proof that it actually works

---

## What you need to build it yourself

**A computer** with:
- **32 GB of memory (RAM).** The five virtual computers use about 26 GB together.
- **About 400 GB of free disk space** (an external SSD works too)
- A processor that can run virtual computers (almost every laptop from the last 8 years can)

**Free software:**

| Software | What it is | Where to get it |
| --- | --- | --- |
| VMware Workstation | Runs "virtual computers" inside your real one | broadcom.com (free for personal use) |
| Ubuntu Server 24.04 | A free operating system, used for 3 virtual computers | ubuntu.com |
| Windows 10 or 11 | The computer we watch and "attack" | Microsoft |
| Kali Linux | A free operating system full of security testing tools | kali.org |
| Splunk Enterprise | The control room that collects and searches logs | splunk.com (free developer license) |
| Git | Saves your work and uploads it to GitHub | git-scm.com |

**Free accounts:** splunk.com and GitHub. Later also Discord.

---

## How to build it (step by step)

Each step has its own guide with every command explained in plain words.

| Step | What you do | Guide |
| --- | --- | --- |
| 1 | Create the five virtual computers and their private network | [docs/01-vm-setup.md](docs/01-vm-setup.md) |
| 2 | Install Splunk, Sysmon and the log forwarder | [docs/02-splunk-sysmon.md](docs/02-splunk-sysmon.md) |
| 3 | The local AI that writes the reports | [docs/03-ai-analyst.md](docs/03-ai-analyst.md) |
| 4 | Incident logbook and Discord | [docs/04-iris-discord.md](docs/04-iris-discord.md) |
| 5 | Practice attacks and the coverage map | [docs/05-purple-team-caldera.md](docs/05-purple-team-caldera.md), [tests/coverage-map.md](tests/coverage-map.md) |
| 6 | Custom SOC dashboard (the SOC Console) | [docs/06-soc-dashboard-plan.md](docs/06-soc-dashboard-plan.md) |
| 7 | Chat with the bot | [docs/07-discord-chat.md](docs/07-discord-chat.md) |
| 8 | Suricata, the network camera | [docs/08-suricata.md](docs/08-suricata.md) |
| - | Start and stop the whole lab with one double-click | [docs/lab-startup.md](docs/lab-startup.md) |

The guides also list **what went wrong and how I fixed it**, because that is where most of the learning happened.

---

## The five virtual computers

A **virtual computer** (virtual machine, or VM) is a complete computer that runs as a program inside your real one. If you break it, you restore a saved copy (a **snapshot**) in seconds.

| Name | Job | Address on the lab network |
| --- | --- | --- |
| win-target | The Windows computer we watch and test attacks on | 192.168.50.10 |
| ai-mw | Runs the local AI and the small app between Splunk and the AI | 192.168.50.20 |
| siem | Runs Splunk, the control room | 192.168.50.30 |
| case-bot | Runs the incident logbook and the Discord bot | 192.168.50.40 |
| soc-attacker | Kali Linux, plays the attacker | 192.168.50.50 |

All five sit on a **private network** (`192.168.50.x`) that your home devices cannot see. Each one also has a second connection used only to download updates.

---

## Growing the lab later

The lab is built so more victims and users can be added without rewriting any detection: alerts and playbooks work for any host name.

1. **More victims on the same laptop (free):** turn off the virtual computers a test doesn't need, use **linked clones** (a copy that shares the original's disk, so it takes only a few GB) and **snapshots** (save a clean state, attack, roll back). Small Linux victims need only 1–2 GB of memory. New victims take the next free addresses (`192.168.50.11`, `.12`, ...) and get the same Sysmon and forwarder setup.
2. **Real users with Active Directory:** add a Windows Server **domain controller** (the server that manages users and computers in a company, free 180-day evaluation) and join the victims to it. This makes company-style attacks testable, such as password guessing and new admin accounts, which are everyday SOC alerts.
   - Future addition (decided 2026-12-12): Server Core domain controller (~2-4 GB RAM; switch kali and siem to text mode first), win-target joins the domain, the DC's Sysmon + Security logs go to Splunk, then AD attack plans in Caldera. The SOC Console **Demo button** is designed to take the DC as a target later (see `docs/06-soc-dashboard-plan.md`).
3. **EDR - a guard that acts inside each computer (future addition, decided 2026-12-12).** Today the lab
   already watches (Sysmon), decides (Splunk alarms + AI + IRIS) and responds (Discord Isolate), but cannot
   stop one program or collect evidence on the machine itself. Planned, lightest first:
   - **Microsoft Defender's own log into Splunk** - win-target's built-in antivirus, ~0 extra memory. A known
     gap in `tests/coverage-map.md`, needed before test 11 (switching off the antivirus).
   - **Velociraptor** (free, ~1 GB) - remote investigation, evidence collection and killing processes; fits
     incident response / digital forensics. Could later add "collect evidence" / "kill process" to the Demo card.
   - Wazuh (full open-source EDR) skipped for now: ~4 GB+ and it overlaps with Splunk.
4. **More hardware when memory runs out:** move the lab to a used mini PC with 64 GB of memory running **Proxmox** (free software for running many virtual computers on a small home server).

Plan: finish Phases 5 and 6 first, then Active Directory and EDR, then hardware only if memory becomes the limit.

---

## What is in this repository

| Folder | What is inside |
| --- | --- |
| `docs/` | The build guides, one per step |
| `configs/` | The exact settings files the lab uses (Sysmon, forwarders, Suricata, Splunk on siem, firewall helpers) |
| `detections/` | The alarm rules for Splunk, one per attack technique |
| `playbooks/` | Short instructions the AI reads when it writes a report |
| `middleware/` | The small app between Splunk and the AI (the "triage app") |
| `bot/` | The Discord bot |
| `console/` | The SOC Console web app (dashboard, Hosts, Hunt, Admin, AI assistant) |
| `scripts/` | Start and stop the whole lab with one double-click, with checks |
| `splunk-app/` | The first dashboard attempt inside Splunk (kept for reference) |
| `tests/` | Results of the practice attacks: was each one caught? (growing) |
| `screenshots/` | Pictures of the lab working |

---

## Which attacks the lab can catch

Each attack technique has a code from **MITRE ATT&CK**, a free public list of the methods real attackers use.

| Code | What the attacker does | Caught? |
| --- | --- | --- |
| T1033 | Checks which user accounts exist and who is logged in (`whoami`, `net user`, `wmic useraccount`) | Yes: see [detection](detections/T1033-account-discovery-burst.md) |
| T1087 (+ T1069.001, T1057, T1135, T1016, T1518.001, T1482) | Lists users, groups, saved passwords, running programs, shares, network settings, security tools | Yes: see [detection](detections/T1087-powershell-discovery-burst.md) |
| T1059.001 | Runs hidden (encoded) PowerShell commands (`powershell -e ...`) | Yes: see [detection](detections/T1059.001-encoded-powershell.md) |
| T1059.003 | Runs a batch file from a user folder such as Temp | Yes: see [detection](detections/T1059.003-batch-from-user-folder.md) |
| T1047 | Starts a program through WMI (a Windows management service) | Yes: see [detection](detections/T1047-wmi-process-creation.md) |
| T1053.005 | Creates a scheduled task, to start again later | Yes: see [detection](detections/T1053.005-new-scheduled-task.md) |
| T1547.001 | Adds itself to the Run key or Startup folder, to start at every login | Yes: see [detection](detections/T1547.001-run-key-startup.md) |
| T1136.001 (+ T1098.007) | Creates a new account, or makes an account an administrator | Yes: see [detection](detections/T1136.001-new-account-or-admin.md) |
| T1036.005 | Hides a program behind a real program's name in the wrong folder (fake `splunkd.exe`) | Yes: see [detection](detections/T1036.005-masquerading-splunkd.md) |
| T1218.011 | Misuses `rundll32` (a Windows program) to run its own code | Yes: see [detection](detections/T1218.011-rundll32-abuse.md) |
| T1070.001 | Clears the Windows event logs to hide its tracks | Yes: see [detection](detections/T1070.001-event-log-cleared.md) |
| T1562.001 | Tries to switch off Microsoft Defender (the antivirus) | Yes: see [detection](detections/T1562.001-defender-protection-off.md) |
| T1003.001 | Tries to copy passwords out of memory (LSASS dump) | Yes: see [detection](detections/defender-threat-detected.md) |
| T1105 | Downloads its tools (certutil, PowerShell, curl, BITS) | Yes: the [download command alarm](detections/T1105-download-command.md) (any connection, HTTPS too), plus the [Defender alarm](detections/defender-threat-detected.md) and [Suricata](detections/suricata-network-alert.md) |
| T1110.001 | Guesses passwords from another machine | Yes: see [detection](detections/T1110.001-password-guessing.md) |
| T1490 | Deletes the restore copies (a ransomware warning sign) | Yes: see [detection](detections/T1490-inhibit-system-recovery.md) |
| T1046 | Scans the network for open doors (ports) | Yes: see [detection](detections/suricata-network-alert.md) |
| T1071.001 | Talks to its control server over the web (command-and-control) | Yes: see [detection](detections/suricata-network-alert.md) |
| T1070.003 | Clears PowerShell's history to hide what was typed | Yes: see [detection](detections/T1070.003-history-cleared.md) |
| T1082 | Reads system and hardware information (many `wmic` questions at once) | Yes: see [detection](detections/T1087-powershell-discovery-burst.md) (a single `systeminfo` alone does not alarm, on purpose) |
| T1018 | Looks for other computers in a company network | Could not run yet: needs Active Directory |

The full list, with dates and Discord card numbers, is in [tests/coverage-map.md](tests/coverage-map.md).


---

## Safety and privacy

- **Keep the lab on its private network.** Never connect the virtual computers directly to your home network (VMware's "Bridged" setting). Practice attacks should stay inside the lab.
- **Never use your personal accounts inside the lab.** Some practice attacks steal saved passwords on purpose. The lab uses its own local accounts instead.
- **Passwords and keys never go in this repository.** They live in a private `.env` file that Git is told to ignore (see `.env.example` for the list of settings, without real values).

---

## Words used in this project

| Word | Plain meaning |
| --- | --- |
| SOC | Security Operations Center: the team that watches for attacks and responds |
| SIEM | The central system that collects logs from many computers and lets you search them. Here: Splunk |
| Log | A computer's diary: a line written every time something happens |
| Sysmon | A free Microsoft tool that writes a very detailed diary of what happens on Windows |
| Forwarder | A small program that sends a computer's logs to Splunk |
| Index | A labelled storage box inside Splunk, for one type of log |
| Detection rule | A saved search that raises an alarm when it finds something suspicious |
| MITRE ATT&CK | A public catalogue of attacker techniques, each with a code like T1033 |
| Snapshot | A saved copy of a virtual computer you can go back to |
| Least privilege | Giving each account only the rights it really needs, nothing more |
