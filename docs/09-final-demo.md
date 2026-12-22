# Final demo - the project tour (15 minutes, captions only)

Real screen recordings of the lab, plus clean cards made as a slide deck in the SOC Console colours
(dark background, teal accent): the cover, the intro, the diagram, a title card for every part (with a
progress bar, part X of 10), the future additions and the thank-you card. No talking: captions bottom left,
one short sentence at a time. Waits are sped up and marked "x8". Quiet copyright-free music, no other sound.
Editor: Clipchamp. Cards: open the deck, press Present and record it with OBS, so the boxes keep their movement.

## The 10 parts

| # | Part | Time | Source |
|---|---|---|---|
| 1 | Introduction | 0:45 | cards: cover + "A complete SOC on one laptop" (5 VMs · 27 techniques caught · 0 missed) |
| 2 | The diagram | 1:30 | title card 02 + diagram card (boxes appear one by one) |
| 3 | Start script | 1:00 | title card 03 + recording |
| 4 | Launching the attack | 1:30 | title card 04 + recording |
| 5 | Catching it, the alert | 3:00 | title card 05 + recording |
| 6 | Handling the alert | 2:00 | title card 06 + recording |
| 7 | The AI assistant | 2:30 | title card 07 + recording |
| 8 | Stop script | 0:45 | title card 08 + recording |
| 9 | Future additions | 1:15 | title card 09 + Active Directory / OpenCTI card |
| 10 | Thank you | 0:45 | thank-you card (GitHub link, LinkedIn link to add) |
| | Total | 15:00 | |

### Captions

**1. Introduction**
- This is the Agentic Home SOC Lab.
- A complete security operations centre, running on one laptop.
- Splunk, Suricata, a local AI, DFIR-IRIS, Discord and Caldera work together.
- Every attack tested was caught by an alarm.

**2. The diagram** (one caption per box as it appears)
- Kali attacks, using Caldera.
- win-target is the victim. Sysmon logs every move.
- Splunk reads the logs and raises an alarm.
- A local AI reads the alarm and writes a report. Suricata watches the network.
- IRIS opens a case and Discord gets a card.
- A human decides: isolate the PC, or let it go.
- Nothing leaves the laptop. No cloud service sees the data.

**3. Start script**
- One double-click starts the whole lab.
- The script starts all five machines and checks each service. (×8)
- It warms up the AI, so the first report comes fast.
- All systems online.
- One key press opens the SOC Console, Splunk, IRIS, Caldera, Discord and the terminals.

**4. Launching the attack**
- This is the SOC Console: the lab's own dashboard.
- The Demo button starts a real attack from Kali.
- Caldera puts an agent on win-target and runs the attack plan.
- Discovery, then a download, then defence evasion: steps a real attacker takes.
- Caldera shows each step as it runs. (×8)

**5. Catching it, the alert**
- Sysmon has logged every command on win-target.
- Splunk's alarm fires within minutes.
- The local AI reads the alarm and the playbook, and writes a report. (×8)
- IRIS opens a case with the AI's report.
- A card arrives in Discord: what happened, how serious, what to do.
- Detection health shows that every alarm is running.
- "Show the logs around this" jumps to the exact attack commands.

**6. Handling the alert**
- The human makes the final call.
- Isolate: win-target is cut off from the network.
- The map shows the machine is isolated.
- Release: only when every card that isolated it is cleared.
- Dismiss: a harmless alarm is closed with a reason.

**7. The AI assistant**
- The AI also answers questions, in plain words.
- "Is anything wrong right now?"
- It reads the lab's live state before it answers.
- The same assistant is in Discord.
- Everything runs locally: the questions never leave the laptop.

**8. Stop script**
- One double-click shuts the lab down.
- Each machine is stopped in the right order. (×8)
- All lab VMs are off.

**9. Future additions**
- Next: Active Directory, a real Windows domain to attack and defend.
- It unlocks the one technique not tested yet, T1018.
- Then OpenCTI: every alarm checked against known attackers.

**10. Thank you**
- Thank you for watching.
- The full build is on GitHub.

## What was built for the demo
- `scripts\Start-SocLab-Demo.cmd` (runs `Start-SocLab.ps1 -Demo`): title, AI warm-up, and at READY nothing is
  open yet; one key opens the SOC Console, Splunk, IRIS, Caldera, Discord and an SSH terminal per machine
  (only when ALL SYSTEMS ONLINE).
- AI speed: ai-mw memory 9500 MB, kali 3072 MB (laptop about 26 of 32 GB, room left for OBS). Cold report
  3 min 32 s, warm 62 s, so the demo start warms the AI up and the triage app keeps it loaded 30 minutes.
- Every isolation must be cleared before win-target is released (see docs/04-iris-discord.md).

## Things learned in the rehearsals
- The start takes about 6 minutes: speed it up in the edit.
- Browser zoom 90% (Ctrl and minus): at 100% the MITRE page's right edge is cut off.
- The Discord card takes a while: Splunk checks every 10 minutes, then the AI needs about a minute. Speed it up.
- **Wait at least 1 hour after any rehearsal** (or record on a fresh start): most alarms pause 30-60 minutes
  per machine after a card, so a second Demo run soon after the first gives only 1 card.
- Stop-SocLab: kali says "no answer" first, then the console badge turns grey. Good as the ending.

## Recording checklist (OBS Studio)
**Once: set up OBS** (free, obsproject.com)
1. Settings -> Video: Base and Output resolution **1920x1080**, **30** frames per second.
2. Settings -> Output -> Recording: format **MP4**; a **hardware** encoder if listed (NVIDIA NVENC, AMD or
   Intel Quick Sync), otherwise x264. Quality: "High Quality".
3. Scene "Demo" -> Sources -> + -> **Display Capture** -> the laptop screen.
4. Mute the microphone (no talking). Keep "Desktop Audio" only for Discord's notification sound.
5. Settings -> Hotkeys: Start Recording **Ctrl+Shift+R**, Stop Recording **Ctrl+Shift+S**.
6. Test: record 30 seconds, play it back, check it is sharp and smooth.

**Before each take: privacy and a clean screen**
- Browser: hide the bookmarks bar (**Ctrl+Shift+B**), close every tab not in the demo, zoom **90%**.
  Log in to the SOC Console BEFORE recording (no password on camera).
- Discord: show only the lab server's alert channel; close DMs and other servers.
- Windows: **Do not disturb** on, other apps closed, personal desktop icons hidden.
- The lab: off, and no Demo run in the last hour.

**Record part by part** (one OBS file per part, parts 3 to 8): stop OBS between parts, keep the lab running.
Mistake during a take? Keep going: it can be cut in the edit.
