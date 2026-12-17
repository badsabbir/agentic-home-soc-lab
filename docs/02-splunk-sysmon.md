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

## 2026-11-21: Sysmon on win-target

- Sysmon v15.22 downloaded from download.sysinternals.com, signature checked (`Get-AuthenticodeSignature` → Valid, Microsoft Corporation), installed with `Sysmon64.exe -accepteula -i sysmonconfig.xml`.
- Config: sysmon-modular **Balanced** profile from the latest GitHub release (`releases/latest/download/sysmonconfig.xml`). The old raw link on `master` now gives 404: profiles moved to release assets.
- Lesson: Balanced has an `include` list for process creation, so harmless programs (notepad) are **not** recorded. Suspicious ones are, tagged with MITRE IDs.
- Proof: `whoami` (T1033 System Owner/User Discovery) recorded as Event ID 1 with parent `powershell.exe`, user `WIN-TARGET\labadmin`, integrity High.
- Copy of the running config kept in `configs/sysmon/` for change tracking.
- Repo copy verified identical to the running config: SHA256 `64BEC37BA849C5F2934A55D2A29E7DDFAE46A30D56F7F2908D1F8A454898797E` (checked with `Get-FileHash` on win-target).

## 2026-11-21: Universal Forwarder on win-target

- Splunk UF 10.6.2.5 downloaded from download.splunk.com, signature checked (Valid, `CN=Splunk LLC`), installed with the GUI wizard (not `msiexec` on the command line, so the `ufadmin` password never lands in a Sysmon `CommandLine` field).
- Receiving indexer: `192.168.50.30:9997`. Inputs in `configs/splunk-uf/inputs.conf` (Sysmon → `sysmon`; Security, System, PowerShell/Operational → `wineventlog`).
- **Problem:** Security events arrived, Sysmon did not. `splunkd.log`: `unable to subscribe to Windows Event Log channel 'Microsoft-Windows-Sysmon/Operational': errorCode=5` (5 = Access denied).
- **Cause:** UF runs as the low-rights virtual account `NT SERVICE\SplunkForwarder`. The Sysmon channel ACL (`wevtutil get-log`) only grants read to SYSTEM, Administrators, Backup/Server Operators and Event Log Readers (`S-1-5-32-573`).
- **Fix (least privilege):** `Add-LocalGroupMember -Group "Event Log Readers" -Member "NT SERVICE\SplunkForwarder"` + restart. Did not switch the service to Local System.
- **Result:** `index=sysmon host="win-target"` → 234 events in 15 min (EventCode 7 image loads = 205, the noisiest; 3 network = 11; 10 process access = 8; 11 file create = 4; 1 process create = 3; 13 registry = 3).
- Field extraction works (Splunk Add-on for Sysmon): `Image`, `ParentImage`, `User`, `CommandLine`, `RuleName` all populated.

```spl
index=sysmon EventCode=1 whoami
| table _time, Image, ParentImage, User, CommandLine, RuleName
```

```spl
index=sysmon EventCode=1 ParentImage="*\\powershell.exe"
| stats count by Image
| sort - count
```
