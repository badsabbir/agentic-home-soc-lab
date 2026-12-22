"""Automated tests for the triage app (middleware/main.py).

They run without the lab: no Ollama, no IRIS, no internet (mock mode and fake services).
Run on ai-mw, in ~/triage-app with the venv active:
    pip install pytest
    python -m pytest -v test_main.py
"""
import importlib
import json
import sys

import httpx
import pytest
from fastapi.testclient import TestClient

SECRET = "test-webhook-secret"
LOOKUP = "test-lookup-token"


@pytest.fixture
def app_module(tmp_path, monkeypatch):
    """A fresh copy of the app in an empty temporary folder, in mock mode, IRIS switched off."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("LOOKUP_TOKEN", LOOKUP)
    monkeypatch.setenv("AI_BACKEND", "mock")
    monkeypatch.setenv("IRIS_URL", "")
    monkeypatch.setenv("ABUSEIPDB_KEY", "a")
    monkeypatch.setenv("VIRUSTOTAL_KEY", "v")
    (tmp_path / "playbooks").mkdir()
    (tmp_path / "playbooks" / "T1033-account-discovery.md").write_text("# test playbook")
    sys.modules.pop("main", None)
    module = importlib.import_module("main")
    yield module
    sys.modules.pop("main", None)


T1033_ALERT = {"search_name": "T1033 Account discovery burst",
               "result": {"host": "win-target", "User": "WIN-TARGET\\labadmin", "_time": "1795783307.091"}}


# ---------------------------------------------------------------- webhook security

def test_webhook_refuses_missing_or_wrong_secret(app_module):
    with TestClient(app_module.app) as client:
        assert client.post("/webhook/splunk", json=T1033_ALERT).status_code == 401
        assert client.post("/webhook/splunk?token=wrong", json=T1033_ALERT).status_code == 401


def test_webhook_accepts_and_triages(app_module):
    with TestClient(app_module.app) as client:
        reply = client.post(f"/webhook/splunk?token={SECRET}", json=T1033_ALERT)
        assert reply.status_code == 200 and reply.json()["received"] is True
        app_module.work_queue.join()   # wait for the worker
    stamp = reply.json()["saved_as"].split("/")[-1].removesuffix(".json")
    report = json.loads(open(f"reports/{stamp}.json").read())
    assert report["status"] == "ok"
    assert report["ai"]["severity_reason"].startswith("MOCK MODE")


# ---------------------------------------------------------------- code safety rules

def test_safety_rules_overrule_mock_low_close(app_module):
    """The mock AI says Low / Close with open questions: the code must not allow that."""
    with TestClient(app_module.app) as client:
        reply = client.post(f"/webhook/splunk?token={SECRET}", json=T1033_ALERT)
        app_module.work_queue.join()
    stamp = reply.json()["saved_as"].split("/")[-1].removesuffix(".json")
    report = json.loads(open(f"reports/{stamp}.json").read())
    assert report["ai"]["decision"] == "Need more data"
    assert report["ai"]["severity"] == "Medium"          # T1033's minimum
    assert len(report["safety_changes"]) == 2


def test_safety_rules_keep_a_good_report(app_module):
    report = {"severity": "High", "decision": "Escalate", "questions_to_answer": ["x"]}
    assert app_module.apply_safety_rules(report, "Medium") == []
    assert report["severity"] == "High" and report["decision"] == "Escalate"


def test_unknown_alert_is_never_sent_to_the_ai(app_module):
    with TestClient(app_module.app) as client:
        reply = client.post(f"/webhook/splunk?token={SECRET}", json={"search_name": "Something new"})
        app_module.work_queue.join()
    stamp = reply.json()["saved_as"].split("/")[-1].removesuffix(".json")
    report = json.loads(open(f"reports/{stamp}.json").read())
    assert "AI not asked" in report["status"] and "ai" not in report


# ---------------------------------------------------------------- facts for the AI

def test_epoch_time_becomes_a_readable_date(app_module):
    facts = app_module.build_facts(T1033_ALERT)
    assert "1795783307" not in facts
    assert "time: 2026-" in facts
    assert "WIN-TARGET/labadmin" in facts               # backslash replaced


# ---------------------------------------------------------------- no alert is lost

def test_interrupted_alert_is_picked_up_at_start(app_module):
    with TestClient(app_module.app) as client:
        reply = client.post(f"/webhook/splunk?token={SECRET}", json=T1033_ALERT)
        app_module.work_queue.join()
    stamp = reply.json()["saved_as"].split("/")[-1].removesuffix(".json")
    # Pretend the app was stopped in the middle of this alert
    app_module.set_status(stamp, "running")
    assert stamp in app_module.unfinished_alerts()
    with TestClient(app_module.app):
        app_module.work_queue.join()
    assert stamp not in app_module.unfinished_alerts()


# ---------------------------------------------------------------- IP lookup

@pytest.mark.parametrize("address", ["192.168.50.10", "10.0.0.1", "127.0.0.1", "169.254.1.1", "::1",
                                     "203.0.113.9"])   # the last one is a documentation-only range
def test_private_addresses_never_leave(app_module, address):
    with TestClient(app_module.app) as client:
        reply = client.get(f"/ip/{address}?token={LOOKUP}")
    assert reply.status_code == 400 and "never sent" in reply.json()["detail"]


def test_ip_lookup_needs_its_own_token(app_module):
    with TestClient(app_module.app) as client:
        assert client.get("/ip/8.8.8.8").status_code == 401
        assert client.get(f"/ip/8.8.8.8?token={SECRET}").status_code == 401   # webhook secret is not enough


def test_ip_lookup_and_cache(app_module, monkeypatch):
    calls = []

    def fake_services(request):
        calls.append(str(request.url))
        if "abuseipdb" in str(request.url):
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": 100, "totalReports": 300}})
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {"malicious": 7}}}})

    real_client = httpx.AsyncClient
    monkeypatch.setattr(app_module.httpx, "AsyncClient",
                        lambda **kw: real_client(transport=httpx.MockTransport(fake_services), **kw))
    with TestClient(app_module.app) as client:
        first = client.get(f"/ip/45.33.32.156?token={LOOKUP}").json()
        second = client.get(f"/ip/45.33.32.156?token={LOOKUP}").json()
    assert first["verdict"] == "malicious" and first["from_cache"] is False
    assert second["from_cache"] is True
    assert len(calls) == 2                                   # one call per service, then the cache


@pytest.mark.parametrize("abuse, vt, expected", [
    ({"status": "ok", "abuse_score": 0}, {"status": "ok", "malicious": 1, "suspicious": 0}, "no known bad reputation"),
    ({"status": "ok", "abuse_score": 0}, {"status": "ok", "malicious": 2, "suspicious": 0}, "suspicious"),
    ({"status": "ok", "abuse_score": 20}, {"status": "ok", "malicious": 0, "suspicious": 0}, "suspicious"),
    ({"status": "ok", "abuse_score": 100}, {"status": "ok", "malicious": 0, "suspicious": 0}, "malicious"),
    ({"status": "failed: x"}, {"status": "not configured"}, "unknown"),
])
def test_ip_verdicts(app_module, abuse, vt, expected):
    assert app_module.ip_verdict(abuse, vt) == expected


# ---------------------------------------------------------------- per-alert code rules (T1070.003, card #55)

HISTORY = "T1070.003 PowerShell history cleared"


def test_history_cleared_by_hand_becomes_high_escalate(app_module):
    """Card #55: parent = powershell.exe, the AI said Medium / Need more data. The code must make it High / Escalate."""
    report = {"severity": "Medium", "severity_reason": "other alerts on the same host in the last hour",
              "decision": "Need more data", "questions_to_answer": ["x"]}
    result = {"parent": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
              "what_ran": ["PowerShell code: Clear-History"]}
    changes = app_module.apply_alert_rules(HISTORY, report, result)
    assert report["severity"] == "High" and report["decision"] == "Escalate"
    assert report["severity_reason"].startswith("Code rule")
    assert len(changes) == 2


def test_history_cleared_by_caldera_stays_as_the_ai_said(app_module):
    report = {"severity": "Medium", "decision": "Need more data", "questions_to_answer": ["x"]}
    result = {"parent": "C:\\CalderaAgent\\splunkd.exe", "what_ran": "new process: powershell.exe -C Clear-History;Clear"}
    assert app_module.apply_alert_rules(HISTORY, report, result) == []
    assert report["severity"] == "Medium"


def test_history_file_deleted_is_high_even_from_caldera(app_module):
    report = {"severity": "Medium", "decision": "Need more data", "questions_to_answer": ["x"]}
    result = {"parent": ["C:\\CalderaAgent\\splunkd.exe"],
              "what_ran": ["new process: powershell -C Remove-Item (Get-PSReadLineOption).HistorySavePath ConsoleHost_history.txt"]}
    app_module.apply_alert_rules(HISTORY, report, result)
    assert report["severity"] == "High"


def test_history_typed_in_open_window_has_no_parent_and_is_high(app_module):
    report = {"severity": "Medium", "decision": "Need more data", "questions_to_answer": ["x"]}
    app_module.apply_alert_rules(HISTORY, report, {"what_ran": "PowerShell code: Clear-History"})
    assert report["severity"] == "High"


def test_other_alerts_are_not_touched_by_the_history_rule(app_module):
    report = {"severity": "Medium", "decision": "Need more data", "questions_to_answer": ["x"]}
    assert app_module.apply_alert_rules("T1033 Account discovery burst", report, {"parent": "x"}) == []


DOWNLOAD = "T1105 Download command by a built-in tool"


def test_download_from_outside_the_lab_becomes_high_escalate(app_module):
    report = {"severity": "Medium", "decision": "Need more data", "questions_to_answer": ["x"]}
    result = {"where_from": ["secure web (HTTPS), outside the lab"], "url": "https://example.com/tool.exe"}
    changes = app_module.apply_alert_rules(DOWNLOAD, report, result)
    assert report["severity"] == "High" and report["decision"] == "Escalate" and len(changes) == 2


def test_plain_download_inside_the_lab_stays_as_the_ai_said(app_module):
    report = {"severity": "Medium", "decision": "Need more data", "questions_to_answer": ["x"]}
    result = {"where_from": "plain web (HTTP), inside the lab", "url": "http://192.168.50.50:8000/tool.txt"}
    assert app_module.apply_alert_rules(DOWNLOAD, report, result) == []
    assert report["severity"] == "Medium"


def test_one_https_download_among_several_is_enough_for_high(app_module):
    report = {"severity": "Medium", "decision": "Escalate", "questions_to_answer": ["x"]}
    result = {"where_from": ["plain web (HTTP), inside the lab", "secure web (HTTPS), inside the lab"]}
    changes = app_module.apply_alert_rules(DOWNLOAD, report, result)
    assert report["severity"] == "High" and len(changes) == 1


# ---------------------------------------------------------------- an alarm without an AI answer is still seen
# (2026-12-20: before this, an AI time-out or a missing playbook sent NO card - the alarm vanished silently)

@pytest.fixture
def fake_iris(app_module, monkeypatch):
    """IRIS switched on, but every call goes to a list instead of the network."""
    sent = []
    monkeypatch.setattr(app_module, "IRIS_URL", "https://iris.test")
    monkeypatch.setattr(app_module, "IRIS_API_KEY", "k")
    monkeypatch.setattr(app_module.ssl, "create_default_context", lambda **kw: None)

    class Reply:
        def raise_for_status(self): pass
        def json(self): return {"data": {"alert_id": 100 + len(sent)}}

    def post(url, json=None, **kw):
        sent.append(json)
        return Reply()
    monkeypatch.setattr(app_module.httpx, "post", post)
    return sent


def _send(app_module, alert):
    with TestClient(app_module.app) as client:
        reply = client.post(f"/webhook/splunk?token={SECRET}", json=alert)
        app_module.work_queue.join()
    return reply.json()["saved_as"].split("/")[-1].removesuffix(".json")


def _row(app_module, stamp):
    with app_module.db() as connection:
        return dict(connection.execute("SELECT * FROM alerts WHERE stamp = ?", (stamp,)).fetchone())


def test_ai_time_out_still_makes_a_card(app_module, fake_iris, monkeypatch):
    def slow(playbook, facts):
        raise httpx.ReadTimeout("timed out")
    monkeypatch.setattr(app_module, "ask_ai", slow)
    stamp = _send(app_module, T1033_ALERT)
    assert len(fake_iris) == 1
    card = fake_iris[0]
    assert card["alert_title"] == "T1033 Account discovery burst on win-target"
    assert card["alert_severity_id"] == app_module.IRIS_SEVERITY["Medium"]     # T1033's minimum
    assert "NO AI TRIAGE. A HUMAN MUST LOOK" in card["alert_description"]
    assert "AI decision: Need more data" in card["alert_description"]
    assert "Summary: Splunk alarm 'T1033 Account discovery burst' fired on win-target" in card["alert_description"]
    assert "timed out" in card["alert_description"] and "host: win-target" in card["alert_description"]
    assert card["alert_tags"] == "no-ai-triage"
    row = _row(app_module, stamp)
    assert row["status"] == "failed" and row["iris_status"] == "sent"       # still counted as an AI failure


def test_alarm_without_playbook_still_makes_a_card(app_module, fake_iris):
    _send(app_module, {"search_name": "Something new", "result": {}})
    assert len(fake_iris) == 1
    assert fake_iris[0]["alert_title"] == "Something new on unknown host"
    assert "no playbook" in fake_iris[0]["alert_description"]


def test_normal_report_card_is_unchanged(app_module, fake_iris):
    _send(app_module, T1033_ALERT)
    assert fake_iris[0]["alert_description"].startswith("AI TRIAGE SUGGESTION. A HUMAN DECIDES.")
    assert "ai-triage" in fake_iris[0]["alert_tags"]


def test_failed_alarm_whose_card_failed_is_retried_at_start(app_module, monkeypatch):
    def slow(playbook, facts):
        raise httpx.ReadTimeout("timed out")
    monkeypatch.setattr(app_module, "ask_ai", slow)
    stamp = _send(app_module, T1033_ALERT)          # IRIS is off here: no card was sent
    assert stamp in app_module.not_in_iris_yet()


# ---------------------------------------------------------------- the AI stays loaded (final demo, 2026-12-22)

def test_ai_request_keeps_the_model_loaded_for_30_minutes(app_module, monkeypatch):
    """Cold, the model loads from disk first (3 min 32 s on 2026-12-22); warm it answers in about 1 minute.
    Every request asks Ollama to keep it loaded for 30 minutes instead of its default 5."""
    sent = {}

    class Reply:
        def raise_for_status(self): pass
        def json(self): return {"response": "{}"}

    def post(url, json=None, timeout=None):
        sent.update(json)
        return Reply()
    monkeypatch.setattr(app_module, "AI_BACKEND", "ollama")
    monkeypatch.setattr(app_module.httpx, "post", post)
    app_module.ask_ai("# playbook", "Alert: test")
    assert sent["keep_alive"] == "30m" and sent["model"] == "llama3.1:8b"
