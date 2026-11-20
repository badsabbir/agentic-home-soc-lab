# Phase 2: Splunk + Sysmon + Suricata

## Status (2026-11-20)

| Step | Status |
| --- | --- |
| Splunk Enterprise installed on `siem` (192.168.50.30), starts on boot | Done |
| Developer license active (Enterprise group, 10 GB/day, expires 9 May 2027) | Done |
| Receiving port 9997 enabled | Done |
| Indexes `sysmon`, `wineventlog`, `suricata` (20 GB max each) | Done |
| Splunk Add-on for Sysmon + Splunk Add-on for Microsoft Windows | Done |
| Snapshot `splunk-ready` | Done |
| Sysmon (sysmon-modular config) on `win-target` | Next |
| Universal Forwarder on `win-target` → 192.168.50.30:9997 | Next |
| First Atomic Red Team test visible in Splunk | Next |
| Suricata on `ai-mw` (promiscuous on lab card) → Splunk | Later |

## Reminders

- Renew the developer license before **9 May 2027** (reminder set for 25 Apr 2027). After expiry Splunk falls back to Free: no alerting, so the webhook chain stops.
- Search is disabled after 45 license warnings in 60 days. Watch daily volume (Sysmon network events are the noisiest).
- License files (`*.license`) are blocked by `.gitignore` and never go in this repo.

## Problems and fixes

- "Stack already has license, cannot add again" when uploading the developer license: it was already installed.
- Splunk stayed in the **Trial** group (500 MB/day, 60 days) even with the developer license installed. Fixed: Settings → Licensing → Change license group → Enterprise → restart.

## Useful checks

```spl
| rest /services/data/indexes
| search title IN ("sysmon", "wineventlog", "suricata")
| table title maxTotalDataSizeMB disabled
```

```spl
| rest /services/data/inputs/tcp/cooked
| table title disabled
```
