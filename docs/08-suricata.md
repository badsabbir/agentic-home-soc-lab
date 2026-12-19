# Phase 8: Suricata - the network camera

Started 2026-12-10 (was "Later" in Phase 2). Sysmon is the camera INSIDE win-target; Suricata watches
the traffic BETWEEN the lab machines and compares it with known attack patterns (rules).

## Plan
| Step | What | Status |
| --- | --- | --- |
| 1 | Health check of ai-mw: memory, disk, CPU, lab network card, Ubuntu version | Done |
| 1b | Can ai-mw hear the OTHER machines' traffic? (promiscuous test with tcpdump, before installing) | Done |
| 2 | Install Suricata on ai-mw (official stable package) | Done (8.0.3) |
| 3 | Listen on the lab card (192.168.50.0/24), promiscuous mode, HOME_NET = the lab | Done |
| 4 | Free rules: Emerging Threats Open via `suricata-update`; config test (`suricata -T`) | Done |
| 5 | Keep eve.json small: alerts + DNS + HTTP + TLS names (no full flow records) | Done (in step 3) |
| 6 | Test: harmless scan from kali -> a Suricata "scan" alert in eve.json | Done |
| 7 | Splunk forwarder on ai-mw -> index `suricata` (already exists on siem) | Done |
| 7b | Tuning: silence known-harmless sources (threshold.config) | Done |
| 8 | Read-only account svc_console may read `suricata`; Hunt page gets a Suricata choice | Done |
| 9 | Splunk alert -> webhook -> AI triage -> IRIS -> Discord, like the Sysmon alerts | Next |
| 10 | Console: network events on the Live logs page / Hunt | |

## Limits (said up front)
- Encrypted traffic (HTTPS): only the site name and certificate are visible, never the content.
- Costs about 0.5-1 GB more memory on ai-mw, which also runs the local AI: checked in step 1.
- Keeping only alerts + DNS/HTTP/TLS keeps the Splunk volume well inside the 10 GB/day licence.

## Step 1 result (2026-12-10 21:42)
- Memory 7 GB, 6.1 GB available with the AI model NOT loaded. llama3.1:8b needs about 5 GB while it
  answers (Ollama unloads it after ~5 min idle), so Suricata must stay small: memory limits in step 3,
  and check `free --human` while the AI answers. 2 GB swap as a cushion.
- Disk: 28 GB free of 48 GB -> enough; eve.json gets log rotation.
- 4 CPU cores. Ubuntu 26.04.1 LTS -> use Ubuntu's own suricata package (check the version first).
- Cards: ens33 = NAT/internet (192.168.10.132), **ens37 = lab (192.168.50.20)** <- Suricata listens here.
  docker0 is down. No Splunk forwarder on ai-mw yet (step 7 installs one).

## Step 1b result: yes, ai-mw hears the whole lab network
`sudo ip link set ens37 promisc on` + `sudo timeout 20 tcpdump --interface=ens37 -n -c 10 'not host 192.168.50.20'`
-> win-target 192.168.50.10 -> siem 192.168.50.30:9997 (the forwarder's logs) AND siem's replies, plus
the laptop's own chatter (192.168.50.1 -> 239.255.255.250:1900 SSDP, -> 192.168.50.255:138 NetBIOS).
0 packets dropped. So VMware's lab switch lets a promiscuous VM see other VMs' traffic: Suricata on
ai-mw can watch all 5 machines. (Promiscuous mode is not permanent yet - made permanent in step 3.)

## Step 2 result
`apt install suricata` -> **Suricata 8.0.3**, Ubuntu package (features include AF_PACKET, JA3/JA4).
The service failed at first, as expected: the default config listens on `eth0`, which ai-mw does not have.
The unit (`/usr/lib/systemd/system/suricata.service`) runs `suricata -D --af-packet -c /etc/suricata/suricata.yaml`,
so the card is chosen in suricata.yaml. There is no /etc/default/suricata.

## Step 3: the lab config (configs/ai-mw/suricata/)
- `suricata.yaml.default` = Ubuntu's original, `suricata.yaml` = the lab version. Every change says `LAB:`:
  - HOME_NET = `[192.168.50.0/24]` (only the lab is "ours")
  - af-packet on **ens37** with **2 threads** (the AI keeps the other cores); af-packet puts the card in
    promiscuous mode itself while Suricata runs, so no separate permanent setting is needed
  - eve.json types: **alert, http (extended), dns, tls (extended: SNI, certificate, JA3/JA4), ssh, dhcp**.
    Left out on purpose: full flow records, stats every 8 s, ~25 other protocols
  - `community-id: true` (a standard connection ID other tools understand)
  - memory: flow 64 MiB (was 128), stream reassembly 128 MiB (was 256), detect profile **low** (was medium)
- Checked here: the file parses as YAML and the values above are what Suricata will read.

## Step 4 result (21:48-21:51)
- `sudo suricata-update`: Emerging Threats Open, **69,700 rules, 53,721 enabled** (the rest are disabled
  by the rule authors), 136 enabled for flowbit dependencies. Its own `suricata -T` passed (~34 s).
- Lab config installed: Ubuntu's original kept as `/etc/suricata/suricata.yaml.ubuntu-default`, the lab
  version put in place with `install --mode=644`. `sudo suricata -T -c /etc/suricata/suricata.yaml`
  -> "Configuration provided was successfully loaded" (rule group caching: 119 loaded, 3 newly cached).

## Suricata running (21:53)
- `systemctl restart suricata` -> active + enabled (starts at boot). suricata.log: "ens37: creating 2
  threads", "Engine started".
- Memory: available 5.7 GB (6.1 GB before) -> Suricata uses about 0.4-0.5 GB. With the AI model loaded
  (~5 GB) about 0.7 GB stays free - fine, keep an eye on it.
- First eve.json lines: TLS and SSH from ai-mw to case-bot = the SOC Console's own checks (IRIS on 443,
  the restricted SSH keys for the bot status and the Discord decisions). So Suricata sees real lab traffic.

## HOME_NET correction before the test: kali counts as "outside"
Most Emerging Threats rules are written as `$EXTERNAL_NET -> $HOME_NET` (from outside to us). With the
whole lab as HOME_NET, kali's attacks on win-target would be "inside to inside" and most rules would
never fire. Now: `HOME_NET: "[192.168.50.0/24,!192.168.50.50]"`, so EXTERNAL_NET (= !HOME_NET) contains
kali - like a real attacker coming from outside.

## Step 6 result: Suricata caught kali's scan (21:57)
HOME_NET change installed (`suricata -T` ok, restarted). On kali: `nmap -Pn --top-ports 1000 -T4 192.168.50.10`.
`/var/log/suricata/fast.log`, all from 192.168.50.50 (kali) to 192.168.50.10 (win-target):
- ET SCAN Suspicious inbound to mySQL port 3306 (sid 2010937)
- ET SCAN Suspicious inbound to PostgreSQL port 5432 (sid 2010939)
- ET SCAN Potential VNC Scan 5800-5820 (sid 2002910, "Attempted Information Leak")
- ET SCAN Suspicious inbound to Oracle SQL port 1521 (sid 2010936)
- ET SCAN Suspicious inbound to MSSQL port 1433 (sid 2010935)
Each appears twice, from kali ports 37016 and 37018: win-target's firewall does not answer, so nmap
tries again. Before the HOME_NET correction these rules could not have matched (kali was "inside").

## Step 7: Splunk Universal Forwarder on ai-mw
- 7a: UF **10.6.2.5** (build b07ce3b48d58, same as win-target), .deb from splunk.com ("Copy wget link"),
  SHA512 checked against Splunk's `.sha512` file, installed with `dpkg --install`.
  Lesson: the first checksum one-liner said "CHECKSUM OK" when NEITHER file existed (empty == empty).
  Fixed version: every part must succeed (`&&`) and `[ -n "$want" ]` refuses an empty checksum.
- 7b: admin user `ufadmin`, password via a one-time `user-seed.conf` (chown splunkfwd, chmod 600) - never on
  a command line. `splunk enable boot-start -systemd-managed 1 -user splunkfwd -group splunkfwd` ->
  `/etc/systemd/system/SplunkForwarder.service`, active. The seed file was consumed; the hash is in
  `/opt/splunkforwarder/etc/passwd` (600, splunkfwd). splunkd runs as **splunkfwd**, not root.
  (The installer first printed "running as non root, cannot operate systemd unit files" - harmless: it
  then installed the unit as root.)
- 7c checks: `/var/log/suricata/eve.json` is 644 (readable by splunkfwd without extra rights).
  siem's UFW: `9997/tcp ALLOW 192.168.50.0/24`.
  **Finding:** the whole lab - including kali - may send "logs" into Splunk on 9997, so an attacker could
  inject fake events. Only win-target (.10) and ai-mw (.20) need it -> tighten after the data flows.
- 7d config files (written as files, so no password on a command line):
  - `configs/siem/soclab_suricata/props.conf` -> siem `/opt/splunk/etc/apps/soclab_suricata/local/`:
    one event per line, time from `"timestamp":"...+0100"`, `KV_MODE = json`, TRUNCATE 50000.
    Installed on siem FIRST, so even the first events get the right time.
  - `configs/ai-mw/splunk-uf/inputs.conf` (monitor eve.json -> index suricata, sourcetype suricata) and
    `outputs.conf` (-> 192.168.50.30:9997) -> ai-mw `/opt/splunkforwarder/etc/apps/soclab_suricata/local/`.

## Step 7 result: Suricata in Splunk (22:26)
props.conf on siem first (+ restart), then inputs/outputs on ai-mw (+ restart). `index=suricata`:
578 events in 24 h - alert 159, http 149, ssh 99, tls 171.
- **No DNS events:** the VMs look up names through their NAT/internet card, not the lab card, so
  Suricata on ens37 never sees those lookups. Known visibility gap.

## Alerts by rule (22:28) and the tuning that followed
| sid | rule | from -> to | count | verdict |
| --- | --- | --- | --- | --- |
| 2221036 | SURICATA HTTP Response excessive header repetition | siem -> laptop | 181 | false positive: Splunk Web answering my browser |
| 2069969 | ET ... Splunk Information Disclosure via REST API (CVE-2018-11409) | laptop -> siem:8000 | 14 | false positive: my logged-in Splunk Web asks server info itself |
| 2010935/36/37/39, 2002910 | ET SCAN MSSQL / Oracle / mySQL / PostgreSQL / VNC | kali -> win-target | 1-2 each | **true positive**: the 21:57 nmap test |
| 2210058 | SURICATA STREAM suspected RST injection | siem -> win-target | 1 | explained: Splunk restart cut the forwarder link |

The SOC lesson: 195 of the first 205 alerts were noise caused by the analyst's own browsing; the real
attack was 9 lines at the bottom. Tuning = `configs/ai-mw/suricata/threshold.config`, switched on with
`threshold-file:` in suricata.yaml. Each rule is silenced only for its ONE harmless source
(`track by_src, ip ...`), so the same rules still fire for kali. Nothing else is suppressed.

### Tuning verified (22:31-22:35)
- suricata.log: "Threshold config parsed: 2 rule(s) found" (22:31:14 test, 22:31:36 service start).
  Suricata active again at 22:31:38.
- 2221036 in the last 15 min: 204 events, first 22:25:53, **last 22:31:16 - before the restart**. None
  since, although Splunk Web was used at 22:33-22:35. 2069969: none in the last 5 min. Tuning works.
- ~~Open: siem UFW accepts 9997 from the whole lab~~ fixed 22:52, see below.

## Step 8: the console sees Suricata (22:40-22:46)
- Splunk Web: Settings -> Roles -> `console_readonly` -> Indexes -> `suricata` ticked as Included.
  (Done in the web page, so no admin password on a command line.) svc_console now reads 4 indexes:
  sysmon, wineventlog, suricata, _internal - still nothing it can change.
- Hunt page: new Index choices "suricata - network alerts only", "suricata - all network events",
  "everything"; new **IP address** box = `(src_ip=X OR dest_ip=X OR SourceIp=X OR DestinationIp=X)`.
  The IP is checked by Python's ipaddress first: an injection attempt like `1.2.3.4) OR index=* (` is
  refused. Suricata columns (event_type, src/dest, alert.signature, http.hostname/url, tls.sni) shown
  only when they hold something.
- Chat lookup: for every named machine, Suricata alerts where its IP is source OR target - also for
  machines without logs of their own (kali, siem, ai-mw, case-bot).
- Live test in Discord (22:44): "What did kali do in the last 2 hours?" -> "no logs from kali itself.
  However ... network alerts from kali. Kali scanned the MSSQL, Oracle SQL, PostgreSQL and mySQL ports
  on 192.168.50.10 ... also VNC ports 5800-5820". Proves the role change and the lookup work.

## Firewall fix on siem: only the two forwarders may deliver logs (22:52)
Finding from step 7c: `9997/tcp ALLOW 192.168.50.0/24` let kali send "logs" into Splunk too (an attacker
could inject fake events or flood the index to hide). Fixed in the safe order - the precise rules first,
the broad one removed after, so the forwarders were never cut off:
```
sudo ufw allow from 192.168.50.10 to any port 9997 proto tcp comment 'win-target forwarder'
sudo ufw allow from 192.168.50.20 to any port 9997 proto tcp comment 'ai-mw forwarder (Suricata)'
sudo ufw delete allow from 192.168.50.0/24 to any port 9997 proto tcp
```
- Proof, attacker side: kali `nc -z -v -w 3 192.168.50.30 9997` -> **Connection timed out**.
- Proof, defender side: Splunk, last 3 min: suricata from ai-mw 159, sysmon from win-target 36 - both
  forwarders still deliver.

## Step 9: Suricata alerts into the triage chain (built 22:55)
- `detections/suricata-network-alert.md`: the Splunk search - one row per source -> target pair in 10 min
  (count, how many different rules, signatures, categories, ports, Suricata severity 1=worst), target
  name as `host` (so IRIS/Discord say "on win-target"), `source` in plain words (kali / admin laptop /
  another lab machine / OUTSIDE). Suricata's own "SURICATA ..." protocol-oddity rules are left out of
  paging (still searchable). Alert made by CLONING the T1087 alert, so the webhook secret is never typed.
- `playbooks/suricata-network-alert.md`: scan vs exploit/control, severity guide (Medium for a scan from
  a lab machine; High if outside / severity 1 / exploit-trojan-control / the target answered),
  5 triage steps with SPL, decide. Important: a scan alone is no reason to isolate - isolation cuts off
  the VICTIM, not the attacker.
- `middleware/main.py` ALERT_RULES: `"Suricata network alert"` -> that playbook, minimum severity Medium.
- `middleware/test-alerts/suricata.json`: the 21:57 scan as a test alert (`./send-test-alert.sh suricata`).
- Tested here: the triage app's 20 tests pass; a mock-mode run builds clean facts, finds the playbook and
  the code safety rules lift the mock's Low/Close to Medium/Need more data.

## Step 9 live (23:01-23:22)
- Test alert (`./send-test-alert.sh suricata`) -> Discord card **#19 "Suricata network alert on win-target"**:
  Medium / Need more data, "kali scanned win-target from 192.168.50.50 on 2026-12-10 21:57:53", next
  step = playbook step 4 (anything new on win-target in the hour after). Dismissed (test).
- Real Splunk alert made by cloning T1087 (webhook kept; time range: the Relative box wants `10` +
  "Minutes Ago", not `-10`). First REAL card: **#20 "Suricata network alert on kali"** - ai-mw
  (192.168.50.20) -> kali 192.168.50.50 port 22 at 23:17:55.
- **False positive caused by our own monitoring:** the SOC Console's status bar knocks on kali:22 and
  :8888 every ~30 s. With kali counted as "outside", those repeated knocks look like an outbound SSH scan.
  Side effect of the HOME_NET decision - expected once you think about it.
- Fix: `configs/ai-mw/suricata/local.rules` with ONE pass rule (sid 9000001):
  `pass tcp 192.168.50.20 any -> 192.168.50.50 [22,8888]` - only that traffic is not inspected; any
  other scan from ai-mw still alerts. Chosen over a threshold suppress (which would hide ALL SSH-scan
  alerts from ai-mw). Listed in suricata.yaml `rule-files` as `/etc/suricata/local.rules`, outside the
  folder suricata-update rewrites. Pass rules are checked first (default action order: pass, drop, reject, alert).
- Pass rule installed 23:34 (the first attempt had never been copied over - checked with
  `ls /etc/suricata/local.rules` and "1 rule files processed"). Now `suricata -T` ok, active,
  **"2 rule files processed. 53722 rules successfully loaded"** (53,721 public + the 1 pass rule).
- Card **#21 "Suricata network alert on win-target"** (23:20 run): the first fully real chain - kali's scan
  at 23:11:32 -> Suricata -> Splunk alert -> webhook -> AI with the playbook -> IRIS -> Discord.
  Medium / Need more data; next step = playbook steps 3+4 for 23:11:32-23:21:32. Dismissed (own test).
- The rule the console's checks tripped: **2003068 "ET SCAN Potential SSH Scan OUTBOUND"** - only 2 times,
  last at 23:22:25. At 23:37 nothing new since the pass rule (23:34:43). Honest caveat: this rule needs a
  burst (several SSH knocks in 2 minutes) and fired only twice in 2 hours anyway, so 3 quiet minutes
  prove little. Re-check next session with the same search: the count must still be 2.
  ```spl
  index=suricata event_type=alert src_ip=192.168.50.20 dest_ip=192.168.50.50
  | stats count, max(_time) as last by alert.signature_id, alert.signature
  ```
- **Re-check 2026-12-11 01:14-01:27:** rule 2003068 over the last 24 h: still **2** alerts (23:17:55 and
  23:22:25, both 192.168.50.20 -> 192.168.50.50 port 22), nothing since - about 2 hours of console checks
  every ~30 s without a new alert. suricata.log: last rule load 2026-12-10 23:34:43 by the running process
  (pid 13922), "2 rule files processed, 53722 rules successfully loaded, 0 rules failed" - after the last
  alert. **Closed: false positive, fixed by sid 9000001.**
- **2026-12-19, the laptop too:** rule 2003068 over 30 days: 4 alerts 192.168.50.1 (the laptop's VMware adapter)
  -> kali:22, 2026-12-12 to 2026-12-18, plus the 2 old ai-mw ones. Nothing from any other source. Decision: a second
  pass rule, **sid 9000002** `pass tcp 192.168.50.1 any -> 192.168.50.50 22`. Same idea as 9000001: only that one
  path is skipped; SSH scans from anywhere else, to anywhere else, still alert.
  Installed 2026-12-19 ~02:35 (`suricata -T` ok, restart). Check: 4 x `ssh kali exit` from the laptop -> **0** SSH Scan
  alerts from 192.168.50.1 in the next 15 minutes, while Suricata kept logging (http 204, ssh 6 from other machines). ✅

## Side quest: siem's disk (2026-12-10/11, after Phase 8)
- 30 GB disk, no spare space in the partition table (no LVM reserve to grow into). At 23:46: **5.9 GB free**
  (6.8 GB on 2026-12-08) - Splunk stops indexing below `minFreeSpace = 5000` MB.
- Quick win: removed 8 disabled snap revisions + `apt clean` -> **7.9 GB free**.
- Real data is tiny (sysmon 28 MB, wineventlog 16 MB, suricata smaller still). The grower was
  **/opt/splunk/var/log/spotlight/**: Splunk 10's "Spotlight" OTel collector writes package metrics into
  spotlight_metrics.json, rotates it at 500 MB and keeps the old ones (1.1 GB by 00:03, 114 MB in 3 hours
  on a busy evening). Checked in server.conf.spec before changing anything.
- Fix: `configs/siem/server-spotlight.conf` -> `[teleport_supervisor] enable_splunk_spotlight = false`
  appended to /opt/splunk/etc/system/local/server.conf.
- Result (00:06-00:09): btool shows `enable_splunk_spotlight = false`; after `splunk restart`,
  spotlight_metrics.json stayed at 121,634,354 bytes over 60 s (nothing writes it any more); splunkd and
  its helpers running. The two rotated 500 MB files deleted (with `sudo sh -c '...'`: the folder is private
  to the splunk user, so a plain `sudo rm ...*` cannot expand the `*` - same trap as with du).
  **Free space: 5.9 GB -> 8.8 GB.** The 121 MB current file stays (frozen, harmless).
- Still to do: realistic size limits per index (Phase 2 set 20 GB each on a 30 GB disk), check that free
  space stays stable over the next days, and maybe switch siem to text mode (no desktop: saves RAM + disk).
- Index limits (00:11): in `/opt/splunk/etc/apps/search/local/indexes.conf` (backup `.bak-2026-12-11`):
  sysmon 1500 MB, wineventlog 500 MB, suricata 1000 MB (was 20480 MB each), all kept 180 days (was ~6
  years). Changed per section with sed, checked with btool before the restart. Record:
  `configs/siem/indexes-limits.conf`.
- After the restart (00:12): last 3 min, suricata from ai-mw 94 events, sysmon from win-target 45 -
  both forwarders still deliver with the new limits. siem disk side quest done (5.9 -> 8.8 GB free,
  the Spotlight grower off, index limits in place).
- **Stability check 2026-12-11 01:10:** `ssh siem df -h /` -> 30 G, 20 G used, **8.8 G free (69 %)**, the same
  as at 00:09: the Spotlight fix holds. Headroom before Splunk stops indexing (5 GB) is still only ~3.8 GB,
  so keep checking before heavy test nights; a bigger virtual disk remains the long-term fix.
- **Check 2026-12-19 01:43:** 7.9 GB free. Where the 30 GB goes: Splunk program ~2.9 GB, splunk-visual-exporter app
  1.3 GB (PDF export, comes with Splunk), supervisor helpers 1.1 GB, indexes 1.1 GB, Splunk's own logs 0.5 GB,
  snapd 3.1 GB, journald 136 MB. Spotlight still quiet. Removed 2 disabled snaps, `apt-get clean`, set
  `refresh.retain=2`. Growth since 11 Dec is normal Ubuntu housekeeping, not a new grower.
