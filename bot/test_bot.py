"""Automated tests for the Discord bot (bot/bot.py).

They run without Discord, IRIS or win-target: clicks are faked and the audit is captured.
Run on case-bot, in ~/soc-bot with the venv active:
    .venv/bin/pip install pytest
    .venv/bin/python -m pytest -v test_bot.py
"""
import asyncio
import importlib
import json
import sys
import time
from types import SimpleNamespace

import pytest

OWNER, RESPONDER, ANALYST, NOBODY = 2, 3, 4, 5
ROLE_ANALYST, ROLE_RESPONDER = 10, 20


@pytest.fixture
def bot_module(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "data").mkdir()
    for name, value in {"DISCORD_TOKEN": "x", "DISCORD_CHANNEL_ID": "1", "DISCORD_OWNER_ID": str(OWNER),
                        "DISCORD_ROLE_ANALYST_ID": str(ROLE_ANALYST),
                        "DISCORD_ROLE_RESPONDER_ID": str(ROLE_RESPONDER),
                        "DISCORD_AUDIT_CHANNEL_ID": "0",
                        "IRIS_URL": "https://192.0.2.1", "IRIS_API_KEY": "k"}.items():
        monkeypatch.setenv(name, value)
    # Use the system's normal certificate list, so no IRIS certificate file is needed in tests
    import certifi
    monkeypatch.setenv("IRIS_CERT", certifi.where())
    sys.modules.pop("bot", None)
    module = importlib.import_module("bot")
    yield module
    sys.modules.pop("bot", None)


def user(user_id, *roles):
    return SimpleNamespace(id=user_id, roles=[SimpleNamespace(id=r) for r in roles])


# ---------------------------------------------------------------- permission levels

@pytest.mark.parametrize("who, allowed", [
    (user(OWNER), {"dismiss", "isolate", "confirmisolate", "release", "confirmrelease"}),
    (user(RESPONDER, ROLE_RESPONDER), {"dismiss", "isolate", "confirmisolate", "release", "confirmrelease"}),
    (user(ANALYST, ROLE_ANALYST), {"dismiss"}),
    (user(NOBODY, 99), set()),
])
def test_permission_levels(bot_module, who, allowed):
    actions = {"dismiss", "isolate", "confirmisolate", "release", "confirmrelease"}
    assert {a for a in actions if bot_module.may_do(who, a)} == allowed


# ---------------------------------------------------------------- button clicks

class FakeResponse:
    def __init__(self):
        self.sent = []

    async def send_message(self, text, **kwargs):
        self.sent.append(text)

    async def edit_message(self, content=None, **kwargs):
        self.sent.append(content)

    async def defer(self):
        self.sent.append("deferred")


def click(bot_module, clicker, custom_id):
    """Fake one button click; return (what the bot answered, what it audited)."""
    import discord
    audited = []
    client = bot_module.SocBot.__new__(bot_module.SocBot)
    client.busy = set()            # normally set in __init__, which this shortcut skips

    async def fake_audit(action, alert_id, who, result, **extra):
        audited.append((action, result))
    client.audit = fake_audit
    interaction = SimpleNamespace(type=discord.InteractionType.component, data={"custom_id": custom_id},
                                  user=clicker, response=FakeResponse())
    asyncio.run(bot_module.SocBot.on_interaction(client, interaction))
    return interaction.response.sent, audited


def test_analyst_cannot_isolate(bot_module):
    sent, audited = click(bot_module, user(ANALYST, ROLE_ANALYST), "isolate:5")
    assert "needs the responder role" in sent[0]
    assert audited[0][0] == "REFUSED isolate"


def test_stranger_cannot_dismiss(bot_module):
    sent, audited = click(bot_module, user(NOBODY), "dismiss:5")
    assert "Not allowed" in sent[0] and audited[0][0] == "REFUSED dismiss"


def test_isolate_asks_are_you_sure_first(bot_module):
    sent, audited = click(bot_module, user(RESPONDER, ROLE_RESPONDER), "isolate:5")
    assert sent[0].startswith("Isolate the host of alert #5?")
    assert audited == []                                  # nothing done yet


def test_only_the_asker_can_confirm(bot_module):
    stamp = int(time.time())
    sent, audited = click(bot_module, user(RESPONDER, ROLE_RESPONDER), f"confirmisolate:5:{OWNER}:{stamp}")
    assert "Only the person who clicked first" in sent[0]
    assert audited[0][0] == "REFUSED confirmisolate"


def test_old_confirmation_expires(bot_module):
    stamp = int(time.time()) - 120
    sent, audited = click(bot_module, user(OWNER), f"confirmisolate:5:{OWNER}:{stamp}")
    assert sent[0].startswith("Too late")
    assert audited[0][0] == "EXPIRED confirmisolate"


def test_release_only_after_isolation(bot_module):
    sent, _ = click(bot_module, user(OWNER), "release:5")
    assert sent[0] == "This host is not isolated by the bot."


def test_unknown_buttons_are_ignored(bot_module):
    sent, audited = click(bot_module, user(OWNER), "format-c:5")
    assert sent == [] and audited == []


# ---------------------------------------------------------------- isolation safety

def test_only_allow_listed_hosts(bot_module):
    assert bot_module.ISOLATION_HOSTS == {"win-target": "192.168.50.10"}
    assert bot_module.host_of({"alert_title": "T1033 burst on SIEM"}) == "siem"
    assert "siem" not in bot_module.ISOLATION_HOSTS       # the bot can never cut Splunk off


def test_ssh_failure_is_reported_not_hidden(bot_module, monkeypatch):
    monkeypatch.setenv("PATH", "/nonexistent")             # no ssh program at all
    answer = asyncio.run(bot_module.run_on_host("192.0.2.1", "status"))
    assert answer.startswith("FAILED")


# ---------------------------------------------------------------- audit file

def test_audit_file_is_json_lines(bot_module):
    bot_module.audit_line("dismiss", 5, "tester", "alert closed in IRIS")
    bot_module.audit_line("isolate", 6, "tester", "ISOLATED (checked)", host="win-target")
    lines = open("data/audit.jsonl").read().splitlines()
    records = [json.loads(line) for line in lines]
    assert [r["action"] for r in records] == ["dismiss", "isolate"]
    assert records[1]["host"] == "win-target"


# ---------------------------------------------------------------- every isolation must be cleared (2026-12-22)
# Sabbir's rule: a machine isolated from several cards stays isolated until EVERY one of those cards is released.

def release_world(bot_module, monkeypatch, isolated_cards):
    """A fake bot, IRIS and win-target. Returns (client, commands sent to win-target, card texts, replies)."""
    commands, marks, replies = [], [], []
    for number, card in enumerate(isolated_cards):
        bot_module.remember(card, 1000 + number)
        bot_module.record_decision(card, "isolated", "badsabbir", host="win-target")

    async def iris_call(method, path, **kw):
        if method == "GET":
            return {"alerts": [{"alert_title": "T1087 Discovery burst on win-target", "alert_source_content": {}}]}
        return {}

    async def run_on_host(ip, command):
        commands.append(command)
        return {"release": "RELEASED", "status": "NOT-ISOLATED"}.get(command, "?")
    monkeypatch.setattr(bot_module, "iris_call", iris_call)
    monkeypatch.setattr(bot_module, "run_on_host", run_on_host)

    client = bot_module.SocBot.__new__(bot_module.SocBot)

    async def audit(action, alert_id, who, result, **extra): pass

    async def mark_message(alert_id, text, view=None): marks.append((alert_id, text))
    client.audit, client.mark_message = audit, mark_message
    return client, commands, marks, replies


def interaction_for(replies):
    async def edit_original_response(content=None, **kw): replies.append(content)
    return SimpleNamespace(user="badsabbir", edit_original_response=edit_original_response)


def test_release_with_another_card_still_holding_keeps_the_machine_isolated(bot_module, monkeypatch):
    client, commands, marks, replies = release_world(bot_module, monkeypatch, [71, 72])
    asyncio.run(bot_module.SocBot.release(client, interaction_for(replies), 71, "badsabbir"))
    assert commands == []                                    # nothing was sent to win-target
    assert bot_module.decision_of(71)["decision"] == "cleared"
    assert "stays ISOLATED" in replies[0] and "#72" in replies[0]
    assert "still isolated" in marks[0][1] and "#72" in marks[0][1]


def test_releasing_the_last_card_really_releases_the_machine(bot_module, monkeypatch):
    client, commands, marks, replies = release_world(bot_module, monkeypatch, [71, 72])
    asyncio.run(bot_module.SocBot.release(client, interaction_for(replies), 71, "badsabbir"))
    asyncio.run(bot_module.SocBot.release(client, interaction_for(replies), 72, "badsabbir"))
    assert commands == ["release", "status"]
    assert bot_module.decision_of(72)["decision"] == "released"
    assert "released (checked)" in replies[-1]


def test_one_isolated_card_releases_straight_away_as_before(bot_module, monkeypatch):
    client, commands, marks, replies = release_world(bot_module, monkeypatch, [71])
    asyncio.run(bot_module.SocBot.release(client, interaction_for(replies), 71, "badsabbir"))
    assert commands == ["release", "status"] and "released (checked)" in replies[0]


def test_a_cleared_card_can_not_be_released_twice(bot_module, monkeypatch):
    client, commands, marks, replies = release_world(bot_module, monkeypatch, [71, 72])
    asyncio.run(bot_module.SocBot.release(client, interaction_for(replies), 71, "badsabbir"))
    sent, _ = click(bot_module, user(OWNER), "release:71")
    assert sent[0] == "This host is not isolated by the bot."
