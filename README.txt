# Agentic SOC & Purple-Team Lab

A home lab that detects simulated attacks, triages them with a local AI and lets a human isolate the host from Discord.

## Stack
- Telemetry: Sysmon, Suricata
- SIEM: Splunk Enterprise
- AI triage: FastAPI + Ollama (local only)
- Cases: DFIR-IRIS
- Response: Discord bot (isolate / dismiss)
- Attack simulation: Atomic Red Team, MITRE Caldera

## Status
- [ ] Phase 1: VM setup
- [ ] Phase 2: Splunk + Sysmon
- [ ] Phase 3: AI middleware
- [ ] Phase 4: DFIR-IRIS + Discord bot
- [ ] Phase 5: Caldera + gap loop