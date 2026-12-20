"""Automated tests for the Live logs page (console/logs.py). No lab needed: Splunk is faked.
Run: python -m pytest -q test_logs.py"""
import pytest

import logs


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    logs._memory.clear()
    logs._hosts.update(at=0.0, list=[])
    calls = []

    def fake(query, timeout=20):
        calls.append(query)
        if query.startswith("| tstats"):
            return [{"host": "win-target", "count": "9"}, {"host": "bad host;", "count": "1"}]
        return [{"_time": "2026-12-20T02:40:01.000+01:00", "index": "sysmon", "host": "win-target",
                 "EventCode": "1", "User": "WIN-TARGET\\labadmin", "CommandLine": "whoami /all"},
                {"_time": "2026-12-20T02:39:00.000+01:00", "index": "suricata", "host": "ai-mw",
                 "event_type": "alert", "src_ip": "192.168.50.50", "dest_ip": "192.168.50.10",
                 "dest_port": "22", "alert.signature": "SOC LAB SSH scan"}]
    monkeypatch.setattr(logs, "splunk_search", fake)
    return calls


def test_only_fixed_pieces_reach_splunk():
    spl, problem = logs.build({"type": "process", "host": "win-target", "user": "labadmin", "range": "5m"})
    assert problem is None
    assert spl.startswith("search index=sysmon EventCode=1 host=win-target ")
    assert 'User="*labadmin*"' in spl and "earliest=-5m" in spl and "| head 50" in spl


@pytest.mark.parametrize("form", [
    {"type": "everything | delete"}, {"range": "30d"}, {"limit": "100000"},
    {"host": "win-target OR index=*"}, {"user": 'x" OR 1=1'}, {"user": "PC\\labadmin"}])
def test_anything_unexpected_is_refused_before_splunk(form, fresh):
    answer = logs.run(form)
    assert answer["problem"] and answer["spl"] is None
    assert fresh == []                    # Splunk was never asked


def test_rows_get_a_plain_type_user_and_detail():
    rows = logs.run({})["rows"]
    assert rows[0] == {"time": "2026-12-20 02:40:01", "host": "win-target", "type": "Program started",
                       "user": "WIN-TARGET\\labadmin", "what": "whoami /all", "index": "sysmon"}
    assert rows[1]["type"] == "Suricata alert"
    assert rows[1]["what"] == "SOC LAB SSH scan  (192.168.50.50 -> 192.168.50.10:22)"


def test_same_question_within_ten_seconds_is_one_search(fresh):
    logs.run({"type": "all"})
    logs.run({"type": "all"})
    assert len(fresh) == 1


def test_host_list_drops_odd_names_and_is_remembered(fresh):
    assert logs.hosts() == ["win-target"]
    logs.hosts()
    assert len(fresh) == 1
