"""Agentic Home SOC Lab - Discord bot (runs on case-bot).

Every 30 seconds: ask IRIS for new AI-triaged alerts -> post each one in #alerts with
[Isolate] and [Dismiss] buttons -> only the lab owner may click -> the decision is
written back to IRIS (Dismiss: alert Closed; Isolate: confirm first, then the alert
becomes a case and the host is cut off the network; Release: confirm, then undo).

Step 4E: isolation goes over SSH with the bot's own key. On the host that key can only
run C:/SOC/isolation.ps1 (forced command) and only from case-bot. The bot never says
"isolated" without asking the host for its status afterwards.

The bot only connects OUT (to Discord and to IRIS on this machine). Nothing connects in.
Messages stay short: full logs never go through Discord's servers.

Phase 7: the lab owner chats with the lab by simply writing to the bot in a PRIVATE MESSAGE
("new chat" makes it forget). /ask in the server also works. The question goes to the SOC Console on ai-mw,
which looks up the real data in Splunk first and lets the local AI explain it. Answers are only
visible to the asker (ephemeral) and kept short, because they pass through Discord's servers.
Chat is read-only: it can never isolate anything - that stays a button a person presses.

Run (from ~/soc-bot, with the venv active):
    python bot.py      (settings in .env, loaded by the service file)
"""
import asyncio
import json
import os
import sqlite3
import ssl
import time
from datetime import datetime

import discord
import httpx
from discord import app_commands

DISCORD_TOKEN = os.environ["DISCORD_TOKEN"]          # from .env, never written in the code
CHANNEL_ID = int(os.environ["DISCORD_CHANNEL_ID"])    # the #alerts channel
OWNER_ID = int(os.environ["DISCORD_OWNER_ID"])        # the lab owner: always allowed (break-glass)
# Permission levels from Discord roles (0 = role not used). Responder can do everything an analyst can.
ROLE_ANALYST_ID = int(os.environ.get("DISCORD_ROLE_ANALYST_ID", "0"))      # may Dismiss
ROLE_RESPONDER_ID = int(os.environ.get("DISCORD_ROLE_RESPONDER_ID", "0"))  # may also Isolate and Release
NEEDED_LEVEL = {"dismiss": "analyst", "cancel": "analyst",
                "isolate": "responder", "confirmisolate": "responder",
                "release": "responder", "confirmrelease": "responder"}
IRIS_URL = os.environ["IRIS_URL"]                     # https://192.168.50.40
IRIS_API_KEY = os.environ["IRIS_API_KEY"]             # the discord-bot IRIS account
IRIS_CERT = os.environ.get("IRIS_CERT", "iris-cert.pem")
AUDIT_CHANNEL_ID = int(os.environ.get("DISCORD_AUDIT_CHANNEL_ID", "0"))  # 0 = no audit channel
AUDIT_FILE = "data/audit.jsonl"                     # one JSON object per line, never rewritten
POLL_SECONDS = 30
CONFIRM_SECONDS = 60      # an "are you sure?" button stops working after this
DB_FILE = "data/bot.db"            # data/ is the only folder the service may write

# Only these hosts may be isolated. Anything else is refused (a mistake could cut off Splunk).
ISOLATION_HOSTS = {"win-target": "192.168.50.10"}
ISOLATION_USER = "labadmin"
SSH_OPTIONS = ["-i", "ssh/isolation_key", "-o", "IdentitiesOnly=yes",
               "-o", "UserKnownHostsFile=ssh/known_hosts", "-o", "StrictHostKeyChecking=yes",
               "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]

# Phase 7 chat: the SOC Console on ai-mw answers. Empty = /ask says chat is not set up.
CONSOLE_URL = os.environ.get("CONSOLE_URL", "")                  # https://192.168.50.20:8080
CONSOLE_ASK_TOKEN = os.environ.get("CONSOLE_ASK_TOKEN", "")      # the same value as BOT_ASK_TOKEN there
CONSOLE_CERT = os.environ.get("CONSOLE_CERT", "console-cert.pem")  # trust exactly the console's certificate
DISCORD_LIMIT = 1900

SEVERITY = {3: ("Low", 0x3498DB), 4: ("Medium", 0xF1C40F), 5: ("High", 0xE74C3C), 6: ("Critical", 0x8E0000)}


def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(text: str) -> None:
    """One line per event in the service log (journalctl)."""
    print(f"{now()} {text}", flush=True)


def audit_line(action: str, alert_id, who: str, result: str, **extra) -> dict:
    """Write one audit record to data/audit.jsonl (JSON Lines: one event per line, append only)."""
    record = {"time": now(), "action": action, "alert_id": alert_id, "who": who, "result": result, **extra}
    with open(AUDIT_FILE, "a", encoding="utf-8") as audit_file:
        audit_file.write(json.dumps(record) + "\n")
    log(f"AUDIT {action} alert #{alert_id} by {who}: {result}")
    return record


# ---------------------------------------------------------------- local memory

def db() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_FILE, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


with db() as setup:
    setup.execute("""
        CREATE TABLE IF NOT EXISTS posted (
            alert_id    INTEGER PRIMARY KEY,   -- IRIS alert number
            message_id  INTEGER,               -- the Discord message that shows it
            posted_at   TEXT,
            decision    TEXT,                  -- dismissed, isolated, isolation failed, released
            decided_by  TEXT,
            decided_at  TEXT
        )""")
    # 2026-12-22: which machine an "Isolate" click cut off, so a Release can see whether OTHER cards still
    # hold the same machine (Sabbir's rule: every isolation must be cleared before the machine is released).
    columns = [row[1] for row in setup.execute("PRAGMA table_info(posted)")]
    if "host" not in columns:
        setup.execute("ALTER TABLE posted ADD COLUMN host TEXT")


def already_posted(alert_id: int) -> bool:
    with db() as connection:
        return connection.execute("SELECT 1 FROM posted WHERE alert_id = ?", (alert_id,)).fetchone() is not None


def remember(alert_id: int, message_id: int) -> None:
    with db() as connection:
        connection.execute("INSERT INTO posted (alert_id, message_id, posted_at) VALUES (?, ?, ?)",
                           (alert_id, message_id, now()))


def decision_of(alert_id: int):
    with db() as connection:
        return connection.execute("SELECT * FROM posted WHERE alert_id = ?", (alert_id,)).fetchone()


def record_decision(alert_id: int, decision: str, user: str, host: str = None) -> None:
    with db() as connection:
        connection.execute("UPDATE posted SET decision = ?, decided_by = ?, decided_at = ? WHERE alert_id = ?",
                           (decision, user, now(), alert_id))
        if host:
            connection.execute("UPDATE posted SET host = ? WHERE alert_id = ?", (host, alert_id))


def still_holding(host: str, alert_id: int) -> list:
    """The OTHER cards that isolated this machine and are not released yet."""
    with db() as connection:
        rows = connection.execute(
            "SELECT alert_id FROM posted WHERE host = ? AND alert_id != ? AND decision IN ('isolated', 'isolating')"
            " ORDER BY alert_id", (host, alert_id)).fetchall()
    return [row["alert_id"] for row in rows]


# ---------------------------------------------------------------- IRIS

iris = httpx.AsyncClient(
    base_url=IRIS_URL,
    verify=ssl.create_default_context(cafile=IRIS_CERT),   # trust only IRIS's own certificate
    headers={"Authorization": f"Bearer {IRIS_API_KEY}"},
    timeout=20,
)


async def iris_call(method: str, path: str, **kwargs):
    reply = await iris.request(method, path, **kwargs)
    reply.raise_for_status()
    body = reply.json()
    if body.get("status") != "success":
        raise RuntimeError(f"IRIS said: {body.get('message')}")
    return body["data"]


async def alert_status_ids() -> dict:
    """IRIS's alert statuses by name, e.g. {'New': 2, 'Closed': 6, ...}."""
    statuses = await iris_call("GET", "/manage/alert-status/list")
    return {status["status_name"]: status["status_id"] for status in statuses}


def line_after(description: str, label: str, limit: int = 300) -> str:
    """Pick one line ('Summary: ...') out of the AI description, kept short for Discord."""
    for line in (description or "").splitlines():
        if line.startswith(label):
            text = line[len(label):].strip()
            return text if len(text) <= limit else text[:limit - 1] + "…"
    return "Not in the report"


def level_of(user) -> str:
    """owner, responder, analyst or none, from the clicker's Discord roles."""
    if user.id == OWNER_ID:
        return "owner"
    role_ids = {role.id for role in getattr(user, "roles", [])}
    if ROLE_RESPONDER_ID and ROLE_RESPONDER_ID in role_ids:
        return "responder"
    if ROLE_ANALYST_ID and ROLE_ANALYST_ID in role_ids:
        return "analyst"
    return "none"


def may_do(user, action: str) -> bool:
    level = level_of(user)
    needed = NEEDED_LEVEL[action]
    if level == "owner" or level == "responder":
        return True
    return level == "analyst" and needed == "analyst"


def alert_link(alert_id: int) -> str:
    return f"{IRIS_URL}/alerts?alert_ids={alert_id}&cid=1"


def build_embed(alert: dict) -> discord.Embed:
    severity, colour = SEVERITY.get(alert.get("alert_severity_id"), ("Unknown", 0x95A5A6))
    description = alert.get("alert_description", "")
    embed = discord.Embed(title=f"#{alert['alert_id']} {alert['alert_title']}", colour=colour,
                          url=alert_link(alert["alert_id"]))
    embed.add_field(name="Severity", value=severity, inline=True)
    embed.add_field(name="AI decision", value=line_after(description, "AI decision:", 60), inline=True)
    embed.add_field(name="Summary", value=line_after(description, "Summary:"), inline=False)
    embed.add_field(name="Next step", value=line_after(description, "Recommended next step:"), inline=False)
    embed.set_footer(text="AI suggestion. A human decides. Full details in IRIS (lab network only).")
    return embed


def decision_buttons(alert_id: int) -> discord.ui.View:
    view = discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label="Isolate", style=discord.ButtonStyle.danger, custom_id=f"isolate:{alert_id}"))
    view.add_item(discord.ui.Button(label="Dismiss", style=discord.ButtonStyle.secondary, custom_id=f"dismiss:{alert_id}"))
    return view


def confirm_buttons(alert_id: int, user_id: int, what: str = "isolate") -> discord.ui.View:
    """'Are you sure?' buttons that carry WHO asked and WHEN: only that person, only for 60 seconds."""
    stamp = int(time.time())
    view = discord.ui.View(timeout=CONFIRM_SECONDS)
    view.add_item(discord.ui.Button(label=f"Yes, {what}", style=discord.ButtonStyle.danger,
                                    custom_id=f"confirm{what}:{alert_id}:{user_id}:{stamp}"))
    view.add_item(discord.ui.Button(label="Cancel", style=discord.ButtonStyle.secondary,
                                    custom_id=f"cancel:{alert_id}:{user_id}:{stamp}"))
    return view


def release_button(alert_id: int) -> discord.ui.View:
    view = discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label="Release", style=discord.ButtonStyle.success, custom_id=f"release:{alert_id}"))
    return view


def working_view(label: str) -> discord.ui.View:
    """A single greyed-out, un-clickable button, e.g. 'Isolating... in progress'."""
    view = discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label=label, style=discord.ButtonStyle.secondary,
                                    disabled=True, custom_id="working"))
    return view


def host_of(alert: dict) -> str:
    """The host name the alert is about: from the AI report, else from the title '... on <host>'."""
    content = alert.get("alert_source_content") or {}
    host = (content.get("ai_report") or {}).get("host") if isinstance(content, dict) else None
    if not host and " on " in alert.get("alert_title", ""):
        host = alert["alert_title"].rsplit(" on ", 1)[1]
    return (host or "").strip().lower()


async def run_on_host(ip: str, word: str) -> str:
    """Send one word (isolate, release, status) to the host's forced command. Returns its answer."""
    try:
        process = await asyncio.create_subprocess_exec(
            "ssh", *SSH_OPTIONS, f"{ISOLATION_USER}@{ip}", word,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    except OSError as error:
        return f"FAILED could not start ssh: {error}"
    try:
        output, errors = await asyncio.wait_for(process.communicate(), timeout=60)
    except asyncio.TimeoutError:
        process.kill()
        return "FAILED no answer within 60 seconds"
    lines = output.decode(errors="replace").strip().splitlines()
    if process.returncode == 255:   # ssh itself failed: host off, wrong key, unknown fingerprint...
        reason = errors.decode(errors="replace").strip().splitlines()
        return f"FAILED ssh: {reason[-1] if reason else 'unknown error'}"
    return lines[-1] if lines else f"FAILED empty answer (exit code {process.returncode})"


# ---------------------------------------------------------------- the bot

async def console_call(path: str, payload: dict) -> dict:
    """Ask the SOC Console (Phase 7). HTTPS, checked against the console's own certificate."""
    context = ssl.create_default_context(cafile=CONSOLE_CERT)
    async with httpx.AsyncClient(verify=context, timeout=240) as client:
        reply = await client.post(f"{CONSOLE_URL}{path}", json=payload,
                                  headers={"Authorization": f"Bearer {CONSOLE_ASK_TOKEN}"})
    if reply.status_code == 403:
        raise RuntimeError("the console refused the bot (token or address not allowed)")
    reply.raise_for_status()
    return reply.json()


def chat_ready() -> str:
    """'' when chat is set up, otherwise what is missing."""
    if not CONSOLE_URL or len(CONSOLE_ASK_TOKEN) < 32:
        return "Chat is not set up yet: CONSOLE_URL / CONSOLE_ASK_TOKEN are missing in the bot's .env."
    if not os.path.exists(CONSOLE_CERT):
        return f"Chat is not set up yet: {CONSOLE_CERT} is missing on case-bot."
    return ""


class SocBot(discord.Client):
    def __init__(self):
        intents = discord.Intents.none()   # no privileged intents
        # private messages TO the bot: Discord gives a bot their text without the privileged
        # "message content" permission, so the bot still cannot read anything in the server's channels
        intents.dm_messages = True
        super().__init__(intents=intents)
        self.status_ids = {}
        self.busy = set()   # alert_ids currently being acted on, so fast repeat clicks do not double-run
        self.tree = app_commands.CommandTree(self)
        self.synced = False
        self.add_chat_commands()

    # ---- Phase 7: chat (lab owner only)

    async def chat_answer(self, user, question: str) -> str:
        """Ask the SOC Console; returns the text to show. Audited either way."""
        who = f"{user} ({user.id})"
        try:
            answer = await console_call("/api/bot/ask", {"question": question, "user": str(user.id)})
            text = answer.get("answer") or answer.get("problem") or "(no answer)"
            result = "answered" if answer.get("answer") else f"problem: {text[:80]}"
        except Exception as error:
            text = f"The SOC Console did not answer: {error}"
            result = f"failed: {str(error)[:80]}"
        audit_line("chat", None, who, result, question=question[:200])
        return text if len(text) <= DISCORD_LIMIT else text[:DISCORD_LIMIT] + " [...]"

    async def chat_forget(self, user) -> str:
        try:
            await console_call("/api/bot/new", {"user": str(user.id)})
            return "New chat: I have forgotten the earlier questions."
        except Exception as error:
            return f"The SOC Console did not answer: {error}"

    async def on_message(self, message: discord.Message):
        """Private messages to the bot = chat. Messages in server channels are never read."""
        if message.guild is not None or message.author.bot:
            return
        who = f"{message.author} ({message.author.id})"
        if message.author.id != OWNER_ID:
            audit_line("chat REFUSED", None, who, "not the lab owner (private message)")
            await message.channel.send("Only the lab owner can chat with the lab.")
            return
        question = (message.content or "").strip()
        if not question:
            return
        missing = chat_ready()
        if missing:
            await message.channel.send(missing)
            return
        if question.lower().strip(" /!.") in ("new chat", "newchat", "reset", "forget"):
            await message.channel.send(await self.chat_forget(message.author))
            return
        if len(question) > 500:
            await message.channel.send("That question is longer than 500 characters - please shorten it.")
            return
        async with message.channel.typing():        # "SOC Lab Bot is typing..." while the AI works
            text = await self.chat_answer(message.author, question)
        await message.reply(text, mention_author=False)

    # ---- /ask and /newchat in the server (answers only visible to the asker)

    def add_chat_commands(self):
        @self.tree.command(name="ask", description="Ask the lab a question (read-only; only you see the answer)")
        @app_commands.describe(question="e.g. What happened on win-target in the last hour?")
        async def ask_command(interaction: discord.Interaction, question: app_commands.Range[str, 1, 500]):
            who = f"{interaction.user} ({interaction.user.id})"
            if interaction.user.id != OWNER_ID:
                audit_line("chat REFUSED", None, who, "not the lab owner")
                await interaction.response.send_message("Only the lab owner can chat with the lab.", ephemeral=True)
                return
            missing = chat_ready()
            if missing:
                await interaction.response.send_message(missing, ephemeral=True)
                return
            # the local AI can take a minute: tell Discord "thinking..." now (it allows 3 s), answer later
            await interaction.response.defer(ephemeral=True, thinking=True)
            text = await self.chat_answer(interaction.user, question)
            await interaction.followup.send(f"> {question[:200]}\n{text}"[:2000], ephemeral=True)

        @self.tree.command(name="newchat", description="Make the lab assistant forget this chat")
        async def newchat_command(interaction: discord.Interaction):
            if interaction.user.id != OWNER_ID:
                await interaction.response.send_message("Only the lab owner can chat with the lab.", ephemeral=True)
                return
            missing = chat_ready()
            if missing:
                await interaction.response.send_message(missing, ephemeral=True)
                return
            await interaction.response.send_message(await self.chat_forget(interaction.user), ephemeral=True)

    async def setup_hook(self):
        self.status_ids = await alert_status_ids()
        asyncio.create_task(self.poll_iris())

    async def on_ready(self):
        log(f"connected to Discord as {self.user}")
        if not self.synced:      # register /ask and /newchat on our server (instant, unlike global commands)
            self.synced = True
            try:
                channel = self.get_channel(CHANNEL_ID) or await self.fetch_channel(CHANNEL_ID)
                guild = discord.Object(id=channel.guild.id)
                self.tree.copy_global_to(guild=guild)
                names = [c.name for c in await self.tree.sync(guild=guild)]
                log(f"slash commands ready: {', '.join('/' + n for n in names)}")
            except Exception as error:
                log(f"slash commands NOT registered: {error}")

    # ---- new alerts from IRIS -> Discord

    async def poll_iris(self):
        await self.wait_until_ready()
        channel = self.get_channel(CHANNEL_ID) or await self.fetch_channel(CHANNEL_ID)
        while True:
            try:
                data = await iris_call("GET", "/alerts/filter", params={
                    "alert_status_id": self.status_ids["New"], "alert_tags": "ai-triage",
                    "per_page": 20, "sort": "asc"})
                for alert in data["alerts"]:
                    if already_posted(alert["alert_id"]):
                        continue
                    message = await channel.send(embed=build_embed(alert), view=decision_buttons(alert["alert_id"]))
                    remember(alert["alert_id"], message.id)
                    await self.audit("posted", alert["alert_id"], "bot", "shown in #alerts",
                                     title=alert["alert_title"])
            except Exception as error:   # IRIS or Discord down: try again next round
                log(f"poll failed: {error}")
            await asyncio.sleep(POLL_SECONDS)

    # ---- button clicks -> IRIS

    async def on_interaction(self, interaction: discord.Interaction):
        if interaction.type != discord.InteractionType.component:
            return
        parts = interaction.data.get("custom_id", "").split(":")
        action, number = parts[0], parts[1] if len(parts) > 1 else ""
        if action not in ("isolate", "dismiss", "confirmisolate", "release", "confirmrelease", "cancel") \
                or not number.isdigit():
            return
        alert_id = int(number)
        who = f"{interaction.user} ({interaction.user.id})"

        if action in ("confirmisolate", "confirmrelease", "cancel"):
            # Confirm buttons carry who asked and when (see confirm_buttons).
            asked_by = int(parts[2]) if len(parts) > 3 and parts[2].isdigit() else -1
            asked_at = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 0
            if interaction.user.id != asked_by:
                await self.audit(f"REFUSED {action}", alert_id, who, "not the person who asked")
                await interaction.response.send_message("Only the person who clicked first can confirm.",
                                                        ephemeral=True)
                return
            if time.time() - asked_at > CONFIRM_SECONDS:
                await self.audit(f"EXPIRED {action}", alert_id, who, f"confirmation older than {CONFIRM_SECONDS} s")
                await interaction.response.edit_message(
                    content=f"Too late: confirmations expire after {CONFIRM_SECONDS} seconds. Nothing changed. "
                            "Click the button on the alert again.", view=None)
                return

        if not may_do(interaction.user, action):
            level = level_of(interaction.user)
            await self.audit(f"REFUSED {action}", alert_id, who,
                             f"not allowed (level: {level}, needs: {NEEDED_LEVEL[action]})")
            await interaction.response.send_message(
                f"Not allowed: '{action}' needs the {NEEDED_LEVEL[action]} role.", ephemeral=True)
            return

        row = decision_of(alert_id)
        releasing = action in ("release", "confirmrelease")
        if releasing and (row is None or row["decision"] != "isolated"):
            await interaction.response.send_message("This host is not isolated by the bot.", ephemeral=True)
            return
        if not releasing and action != "cancel" and row is not None and row["decision"]:
            await interaction.response.send_message(
                f"Already decided: {row['decision']} by {row['decided_by']} at {row['decided_at']}.", ephemeral=True)
            return

        # A lock so two fast clicks (e.g. Isolate pressed 3x) cannot run the action 3 times.
        if action in ("dismiss", "confirmisolate", "confirmrelease"):
            if alert_id in self.busy:
                await interaction.response.send_message("Already working on this alert, please wait.", ephemeral=True)
                return
            self.busy.add(alert_id)

        try:
            await self.dispatch_action(interaction, action, alert_id, who)
        finally:
            self.busy.discard(alert_id)

    async def dispatch_action(self, interaction, action, alert_id, who):
        if action == "dismiss":
            await interaction.response.defer()
            await self.dismiss(interaction, alert_id, who)
        elif action == "isolate":
            # Isolation cuts a computer off the network: ask once more, only the owner sees this.
            await interaction.response.send_message(
                f"Isolate the host of alert #{alert_id}? It will lose its network (except to Splunk).",
                view=confirm_buttons(alert_id, interaction.user.id), ephemeral=True)
        elif action == "confirmisolate":
            await interaction.response.edit_message(content="Isolating… (up to a minute)",
                                                    view=working_view("Isolating… in progress"))
            await self.set_card_working(alert_id, "Isolating… in progress")
            await self.isolate(interaction, alert_id, who)
        elif action == "release":
            await interaction.response.send_message(
                f"Release the host of alert #{alert_id}? It gets its full network back.",
                view=confirm_buttons(alert_id, interaction.user.id, "release"), ephemeral=True)
        elif action == "confirmrelease":
            await interaction.response.edit_message(content="Releasing…",
                                                    view=working_view("Releasing… in progress"))
            await self.set_card_working(alert_id, "Releasing… in progress")
            await self.release(interaction, alert_id, who)
        elif action == "cancel":
            await interaction.response.edit_message(content="Cancelled. Nothing changed.", view=None)
            await self.audit("cancel", alert_id, who, "confirmation cancelled, nothing changed")

    async def dismiss(self, interaction: discord.Interaction, alert_id: int, who: str):
        try:
            await iris_call("POST", f"/alerts/update/{alert_id}", json={
                "alert_status_id": self.status_ids["Closed"],
                "alert_note": f"Dismissed by {interaction.user} via Discord at {now()}."})
        except Exception as error:
            await self.audit("dismiss", alert_id, who, f"FAILED: {error}")
            await interaction.followup.send(f"IRIS update failed: {error}. Nothing was changed.", ephemeral=True)
            return
        record_decision(alert_id, "dismissed", who)
        await self.audit("dismiss", alert_id, who, "alert closed in IRIS")
        await self.mark_message(alert_id, f"Dismissed by {interaction.user} at {now()}")

    async def isolate(self, interaction: discord.Interaction, alert_id: int, who: str):
        try:
            alert = (await iris_call("GET", "/alerts/filter", params={"alert_ids": alert_id}))["alerts"][0]
        except Exception as error:
            await interaction.edit_original_response(content=f"IRIS not reachable: {error}. Nothing was changed.", view=None)
            return
        host = host_of(alert)
        ip = ISOLATION_HOSTS.get(host)
        if ip is None:
            await self.audit("isolate", alert_id, who, "REFUSED: host not on the allow list", host=host)
            await interaction.edit_original_response(
                content=f"Can't isolate '{host}': it is not on the bot's allow list. Nothing was changed.", view=None)
            return

        # Mark the decision NOW, before the slow IRIS/SSH work, so a repeat click a few seconds
        # later is stopped by the "already decided" check (and does not open a second case).
        record_decision(alert_id, "isolating", who, host=host)

        # 1. Open the IRIS case first: whatever happens next, a human has a case to follow up.
        try:
            case = await iris_call("POST", f"/alerts/escalate/{alert_id}", json={
                "case_title": alert["alert_title"],
                "note": f"Isolation of {host} requested by {interaction.user} via Discord at {now()}.",
                "case_tags": "ai-triage,isolation",
                "import_as_event": True, "iocs_import_list": [], "assets_import_list": []})
            case_text = f"case #{case.get('case_id')}"
        except Exception as error:
            case_text = f"no case (IRIS failed: {error})"

        # 2. Isolate, then 3. ask the host whether it really is isolated.
        answer = await run_on_host(ip, "isolate")
        status = await run_on_host(ip, "status")
        isolated = status.startswith("ISOLATED")
        result = f"{host}: isolate -> {answer}; status -> {status}"
        await self.audit("isolate", alert_id, who, "ISOLATED (checked)" if isolated else "FAILED",
                         host=host, detail=result, case=case_text)
        record_decision(alert_id, "isolated" if isolated else "isolation failed", who, host=host)

        try:
            await iris_call("POST", f"/alerts/update/{alert_id}", json={
                "alert_note": f"{'Isolated' if isolated else 'ISOLATION FAILED'} at {now()} by {interaction.user}: {result}"})
        except Exception as error:
            log(f"could not write the isolation result to IRIS alert #{alert_id}: {error}")

        if isolated:
            await interaction.edit_original_response(content=f"{host} is ISOLATED (checked). {case_text} in IRIS.", view=None)
            await self.mark_message(alert_id, f"Isolated by {interaction.user} at {now()}: {case_text}",
                                    view=release_button(alert_id))
        else:
            await interaction.edit_original_response(
                content=f"ISOLATION FAILED for {host}: {answer} / {status}. {case_text} in IRIS. Check the host by hand.", view=None)
            await self.mark_message(alert_id, f"ISOLATION FAILED at {now()}: {status}. {case_text}")

    async def release(self, interaction: discord.Interaction, alert_id: int, who: str):
        alert = (await iris_call("GET", "/alerts/filter", params={"alert_ids": alert_id}))["alerts"][0]
        host = host_of(alert)
        ip = ISOLATION_HOSTS.get(host)
        if ip is None:
            await interaction.edit_original_response(content=f"Can't release '{host}': not on the allow list.", view=None)
            return
        # Every isolation must be cleared (2026-12-22): if other cards still hold this machine, clear only
        # this card and leave the machine isolated. "cleared" is not "released", so the SOC Console's map
        # keeps showing the machine as isolated.
        holders = still_holding(host, alert_id)
        if holders:
            cards = ", ".join(f"#{number}" for number in holders)
            record_decision(alert_id, "cleared", who)
            await self.audit("release", alert_id, who, "CLEARED (machine stays isolated)", host=host, held_by=cards)
            try:
                await iris_call("POST", f"/alerts/update/{alert_id}", json={
                    "alert_note": f"Cleared at {now()} by {interaction.user}; {host} stays isolated (held by {cards})."})
            except Exception as error:
                log(f"could not write the clear to IRIS alert #{alert_id}: {error}")
            await interaction.edit_original_response(
                content=f"{host} stays ISOLATED: still held by card {cards}. Release that card too to free it.",
                view=None)
            await self.mark_message(alert_id, f"Cleared by {interaction.user} at {now()}: "
                                              f"{host} still isolated (held by {cards})")
            return
        answer = await run_on_host(ip, "release")
        status = await run_on_host(ip, "status")
        released = status == "NOT-ISOLATED"
        result = f"{host}: release -> {answer}; status -> {status}"
        await self.audit("release", alert_id, who, "RELEASED (checked)" if status == "NOT-ISOLATED" else "FAILED",
                         host=host, detail=result)
        try:
            await iris_call("POST", f"/alerts/update/{alert_id}", json={
                "alert_note": f"{'Released' if released else 'RELEASE FAILED'} at {now()} by {interaction.user}: {result}"})
        except Exception as error:
            log(f"could not write the release result to IRIS alert #{alert_id}: {error}")
        if released:
            record_decision(alert_id, "released", who)
            await interaction.edit_original_response(content=f"{host} is released (checked).", view=None)
            await self.mark_message(alert_id, f"Released by {interaction.user} at {now()}")
        else:
            await interaction.edit_original_response(
                content=f"RELEASE FAILED for {host}: {answer} / {status}. Use the VMware console (see isolation.ps1).",
                view=None)

    async def audit(self, action: str, alert_id, who: str, result: str, **extra):
        """Record an action in the audit file and post it to the #soc-audit channel."""
        record = audit_line(action, alert_id, who, result, **extra)
        if not AUDIT_CHANNEL_ID:
            return
        try:
            channel = self.get_channel(AUDIT_CHANNEL_ID) or await self.fetch_channel(AUDIT_CHANNEL_ID)
            extra_text = "".join(f" | {k}: {v}" for k, v in extra.items())
            await channel.send(f"`{record['time']}` **{action}** alert #{alert_id} by {who} → {result}{extra_text}")
        except Exception as error:   # the audit file is the record; the channel is a convenience
            log(f"audit channel post failed: {error}")

    async def mark_message(self, alert_id: int, text: str, view=None):
        """Show the decision on the alert's message; remove its buttons (or show new ones)."""
        row = decision_of(alert_id)
        channel = self.get_channel(CHANNEL_ID) or await self.fetch_channel(CHANNEL_ID)
        message = await channel.fetch_message(row["message_id"])
        embed = message.embeds[0]
        embed.add_field(name="Decision", value=text, inline=False)
        await message.edit(embed=embed, view=view)

    async def set_card_working(self, alert_id: int, label: str):
        """Grey out the alert card's buttons (replace them with one disabled 'in progress' button)."""
        try:
            row = decision_of(alert_id)
            channel = self.get_channel(CHANNEL_ID) or await self.fetch_channel(CHANNEL_ID)
            message = await channel.fetch_message(row["message_id"])
            await message.edit(view=working_view(label))
        except Exception as error:   # the real protection is the lock; this is only visual
            log(f"could not grey the card for alert #{alert_id}: {error}")


if __name__ == "__main__":
    SocBot().run(DISCORD_TOKEN)
