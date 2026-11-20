# Agentic SOC & Purple-Team Lab

A home lab that detects simulated attacks, triages them with a local AI and lets a human isolate the compromised host from Discord.

## How it works

1. **Simulate** attacks with Atomic Red Team and MITRE Caldera
2. **Collect** logs with Sysmon (endpoint) and Suricata (network)
3. **Detect** with Splunk correlation rules that fire a webhook
4. **Enrich** in a FastAPI app: asset criticality and offline IOC lookups
5. **Triage** with a local LLM (Ollama) that reads only local playbooks
6. **Track** the incident as a DFIR-IRIS case
7. **Respond** from a Discord card: a human clicks Isolate or Dismiss

The AI only writes triage notes. It can never trigger containment by itself.

## Lab layout

| VM | OS | Lab IP | Role |
| --- | --- | --- | --- |
| Windows target | Windows Server 2022 | 192.168.50.10 | Sysmon, Splunk forwarder, Atomic Red Team |
| AI & Middleware | Ubuntu Server 24.04 | 192.168.50.20 | FastAPI, Ollama, Suricata |
| SIEM | Ubuntu Server 24.04 | 192.168.50.30 | Splunk Enterprise |
| Case & Bot | Ubuntu Server 24.04 | 192.168.50.40 | DFIR-IRIS, Discord bot |
| Kali | Kali Linux | 192.168.50.50 | MITRE Caldera |

Host: laptop, 32 GB RAM, VMware Workstation. Lab network `soc-lab` (VMnet2, host-only) is isolated from the home network.

## Status

- [x] Phase 1: VM setup and lab network
- [ ] Phase 2: Splunk + Sysmon + Suricata (in progress: Splunk ready)
- [ ] Phase 3: AI middleware (FastAPI + Ollama + RAG)
- [ ] Phase 4: DFIR-IRIS + Discord bot + isolation
- [ ] Phase 5: Caldera campaigns + weekly detection-gap loop

## Repo structure

| Folder | Contents |
| --- | --- |
| `docs/` | Build guides, one file per phase |
| `detections/` | Splunk SPL rules, one file per MITRE ATT&CK technique |
| `playbooks/` | Markdown runbooks the local AI uses for triage |
| `middleware/` | FastAPI webhook and triage code |
| `bot/` | Discord bot code |
| `tests/` | Atomic Red Team results: technique, rule, detected yes/no |
| `screenshots/` | Evidence (tokens and secrets blurred) |

## Detection coverage

| ATT&CK ID | Technique | Rule | Tested | Detected |
| --- | --- | --- | --- | --- |
| | | | | |

## Security notes

- Secrets live in `.env` (see `.env.example`) and are never committed.
- All VMs use NAT + an isolated host-only network. No bridged adapters.
