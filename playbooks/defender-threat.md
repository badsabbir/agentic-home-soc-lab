# Playbook: Defender detected a threat

**Alert:** `Defender detected a threat` (Splunk, every 10 minutes)
**Fires when:** Microsoft Defender on the host detected a threat (1116), acted on it (1117) or FAILED to act
(1118 / 1119).
**MITRE ATT&CK:** depends on the threat. Name a technique only if the facts show it (for example a command line
with `certutil -urlcache` = T1105 Ingress Tool Transfer). Otherwise write "Not in the facts".

## What it means

Defender is the antivirus built into Windows. When it stops something, the attack did not succeed **this time**
- but someone or something **tried**. In the summary, always give the threat name (`threats`), what Defender did
(`what_defender_did`) and WHERE it was found (`where`: a file path, or `CmdLine:_...` = the command that was
blocked). If `what_defender_did` contains "FAILED", say so first: the threat may still be active.
**If `where` is a command line, describe ONLY what that command literally shows:** name the program it runs
first (e.g. rundll32, certutil, powershell, cmd) and what it does in plain words. Mention an address ONLY if
one is written in the command (http://..., an IP). Never invent a download, an address or a file that is not
in the text. If you cannot tell what it does, write the program name and "the full command is in the facts".

## Reading the facts

- `where` starting with `CmdLine:_` = Defender blocked a **command** before it ran; the text after it is the
  full command. Look for web addresses (`http://...`) and IP addresses: that is where a tool was coming from.
- `where` starting with `file:_` = a **file** on disk; the path shows where it was dropped.
- `Detection_User` / `process` "Unknown" or SYSTEM = Defender itself, not the attacker.
- In this lab, `192.168.50.50` is kali (the lab attack machine). An address outside 192.168.50.x is the internet.

## Severity guide

- **High (default):** Severe or High threats; ANY "action FAILED"; a blocked command that downloads from an
  address; or another alert on the same host in the last hour.
- **Medium:** Low / Moderate threats (adware, "potentially unwanted" programs) that were removed, with no other
  activity.

## Triage steps

1. **What, where, and did Defender win?** Read `threats`, `severity`, `what_defender_did`, `where`.
2. **Who tried?** The parent of the blocked command (Sysmon 1) a moment before `_time`:
   ```spl
   index=sysmon host="<host>" EventCode=1 earliest=-30m (Image="*\\cmd.exe" OR Image="*\\powershell.exe")
   | table _time, User, ParentImage, CommandLine
   ```
3. **Did anything get through?** Another way to the same address (Sysmon 3 network connections to it, Suricata
   alerts for it), a downloaded file (Sysmon 11), or other tools tried after the block.
4. **Is Defender still on?** Any Defender 5001 (real-time protection off) or 5007 (settings changed) right
   before or after - attackers try to switch it off after a block.
5. **Anything else on this host?** Other alerts in the last 24 hours.

## Decide

- **Close** only for a planned test (say which) or a low-severity potentially-unwanted program that was removed.
- **Escalate** for Severe / High threats, failed actions, blocked downloads from an address, or a follow-up try.
- **Isolate** if the action FAILED, or step 3 shows something got through. A human decides; the AI only recommends.

## Known blind spots

- Only what Defender recognises.
- Nothing arrives if Defender was turned off first (see the planned "Defender turned off" alarm).
