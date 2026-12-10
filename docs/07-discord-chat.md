# Phase 7: chat with the lab in Discord

Goal (README): ask questions like *"What happened on win-target in the last hour?"*. The app looks up
the real answer in Splunk first, then the local AI explains it in plain words. Read-only. Only the lab
owner. Short answers, because they pass through Discord's servers.

## How it works (built 2026-12-10)
```
Discord  /ask question  ->  bot on case-bot  --HTTPS (console certificate checked)-->  SOC Console on ai-mw
                                                                                     |  1. fixed Splunk searches
                                                                                     |  2. lab facts + chat memory
                                                                                     |  3. local AI (Ollama)
Discord  <- answer, only visible to the asker  <-  bot  <-----------------------------
```
- **One brain:** the bot does not get its own AI or Splunk access. It asks the SOC Console, which
  already has the read-only Splunk account, the lab facts, the rules and the chat memory (Phase 6).
- **Slash commands, not reading messages:** `/ask` and `/newchat`. The bot still runs with
  `Intents.none()` - it never gets the "read all messages" permission (a privileged intent).
- **Only the owner** (`DISCORD_OWNER_ID`). Anyone else gets "Only the lab owner can chat" and an audit line.
- **Ephemeral answers:** only the asker sees them. Max ~1900 characters (Discord's limit is 2000), the AI
  is asked for at most 8 short lines and no raw log lines.
- **Discord's 3-second rule:** the bot answers "thinking..." at once (`defer`) and sends the real
  answer when the laptop's AI is done.
- **Audit:** every question (first 200 characters) and its result go to `data/audit.jsonl`.

### "Look up first" (`console/chatlookup.py`)
If the question names a lab machine (from lab.json, whole word) and optionally a time ("30 min",
"2 hours", "today", "last week"; default 1 hour, max 7 days), the CODE runs 3 fixed read-only searches
for that host and window: kinds of events, programs started (Sysmon 1), network connections (Sysmon 3),
plus that host's alerts from the triage database. The AI never writes a Splunk search: only the host
name (validated in lab.json) and a number of minutes are filled in. Machines that send no logs
(everything except win-target today) are named as such, so the AI does not guess.

### The door in the console (`/api/bot/ask`, `/api/bot/new`)
No login session; instead ALL of: request from case-bot's IP (lab.json) + `Authorization: Bearer
BOT_ASK_TOKEN` (compared in constant time) + token at least 32 characters (no token = door closed).
Tested: right IP + token -> answer; wrong IP, wrong/no token -> 403; other console pages still need login.
Chat memory per Discord user: chat id `discord-<user id>` (same rules as the bubble: last 3 questions,
forgotten after 30 min, `/newchat`, or a console restart).

## Setup
1. ai-mw: copy `chatlookup.py ask.py main.py`; add `BOT_ASK_TOKEN` to `~/soc-console/.env` (generated
   there, never typed or shown); UFW: allow 8080 from case-bot only; restart soc-console.
2. case-bot: copy `bot.py`, `test_bot.py`, `console/console-cert.pem` -> `~/soc-bot/console-cert.pem`;
   add `CONSOLE_URL`, `CONSOLE_ASK_TOKEN` (same value, piped across without showing it), `CONSOLE_CERT`;
   restart soc-bot; log shows `slash commands ready: /ask, /newchat`.
3. Discord: type `/ask`.

## Tests
- `bot/test_bot.py`: 14 pass. One old test had been failing since 2026-12-07 (its shortcut skipped
  `__init__`, so `busy` was missing) - fixed in the test, not in the bot.
- Chat command tested with a fake console: owner -> thinking, then the answer (ephemeral); stranger ->
  refused + audit; `/newchat` -> forgets.

## Live (2026-12-10 19:43)
- Setup done: BOT_ASK_TOKEN on ai-mw, UFW 8080 allowed from case-bot (a first rule added on case-bot by
  mistake was removed again), bot restarted -> `slash commands ready: /ask, /newchat`.
- Note: the commands are registered on the lab server only, so they do not appear in a private message
  with the bot (that is where the first try was typed).
- First real question in #alert: "What happened on win-target in the last hour?" -> about 3 minutes,
  answer built from the real lookup: 723 Sysmon 7 (image loaded) events, MicrosoftEdgeUpdate.exe started
  3 times, 57 network connections (mDNS 224.0.0.251:5353 and ff02::fb:5353, 52.123.129.14:443, ...),
  27 registry value set, 8 file created, no alerts. Ephemeral ("Only you can see this").

## Simpler: chat in a private message (2026-12-10, Sabbir's feedback)
Sabbir found `/ask` + `/newchat` clumsy. Now he just writes to the bot in a private message (DM), like
chatting with a person; "new chat" (or "reset" / "forget") makes it forget. `/ask` stays as a backup.
- Only ONE extra intent: `dm_messages` (not privileged). Discord gives a bot the text of private messages
  sent TO it without the privileged "message content" permission, so the bot still cannot read
  anything in the server's channels (`message_content` and `guild_messages` stay off - checked in a test).
- Owner only: anyone else who writes to it gets "Only the lab owner can chat" + an audit line.
- While the AI works, Discord shows "SOC Lab Bot is typing...". The answer is a reply to the question.
- Tested with fakes: owner DM -> typing, then the answer; "New chat" -> forgets; stranger -> refused and
  audited; a message in a server channel or from another bot -> ignored. All 14 old tests still pass.
- First private-message test (20:04): worked, but the AI said "the most common program loaded was
  x2644". Cause: the facts wrote counts as `x2644`, and the 24-hour Overview totals sat next to the
  1-hour lookup. Fix: counts are written as "2644 times", the Overview line says "in the LAST 24 HOURS,
  all hosts", the lookup line says "in this window", and an empty program name shows as "(no name)".
- Rule 6 now also says: never say "LAB FACTS"/"REFERENCE" to the analyst (seen in the 20:08 answer).
- 20:14 after the fixes + "new chat": clean answer ("The lab's checks show that in the last hour..."),
  real counts, no "x2644", no "LAB FACTS". Phase 7 ticked in the README.
  Small leftover: the model described Sysmon 7 as "programs loaded into other programs" (it means a
  DLL/module loaded into a program) - a limit of the small 8B model, not of the data.
