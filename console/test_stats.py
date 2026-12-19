"""Automated tests for the Alerts page numbers (console/stats.py). No lab needed: a temporary database
and report files stand in for ~/triage-app. Run: python -m pytest -q test_stats.py"""
import json
import sqlite3
from datetime import datetime

import pytest

import alerts
import stats

NOW = datetime(2026, 12, 19, 3, 0, 0)


@pytest.fixture
def triage(tmp_path, monkeypatch):
    (tmp_path / "data").mkdir()
    (tmp_path / "reports").mkdir()
    db = tmp_path / "data" / "triage.db"
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE alerts (stamp TEXT PRIMARY KEY, alert_name TEXT, host TEXT, status TEXT,"
                  " severity TEXT, decision TEXT)")
    monkeypatch.setattr(alerts, "DB_FILE", db)
    monkeypatch.setattr(alerts, "REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr(stats, "REPORTS_DIR", tmp_path / "reports")

    def add(stamp, name, severity, decision, event_time=None, corrected=False, status="ok"):
        with sqlite3.connect(db) as c:
            c.execute("INSERT INTO alerts VALUES (?,?,?,?,?,?)", (stamp, name, "win-target", "done", severity, decision))
        facts = f"Alert: {name}\nhost: win-target\n" + (f"time: {event_time}\n" if event_time else "")
        report = {"status": status, "facts_sent_to_ai": facts, "ai": {"decision": decision, "severity": severity},
                  "safety_changes": ["severity Medium -> High"] if corrected else []}
        (tmp_path / "reports" / f"{stamp}.json").write_text(json.dumps(report))
    return add


def test_per_day_keeps_empty_days_and_counts_severities(triage):
    triage("20261219-004500", "T1070.003 PowerShell history cleared", "High", "Escalate", "2026-12-19 00:40:00")
    triage("20261219-011000", "T1105 Download command by a built-in tool", "High", "Escalate", "2026-12-19 01:05:00")
    triage("20261218-221000", "T1490 Inhibit system recovery", "Medium", "Need more data", "2026-12-18 22:04:00")
    result = stats.get_stats(now=NOW)
    assert result["problem"] is None
    assert len(result["per_day"]) == 14 and result["per_day"][0]["total"] == 0
    assert result["per_day"][-1] == {"day": "2026-12-19", "High": 2, "Medium": 0, "Low": 0, "none": 0, "total": 2}
    assert result["per_day"][-2]["Medium"] == 1


def test_noisiest_ranks_by_count(triage):
    for minute in ("10", "20", "30"):
        triage(f"20261218-22{minute}00", "T1087 PowerShell discovery burst", "Medium", "Need more data")
    triage("20261218-230000", "T1033 Account discovery burst", "Medium", "Need more data")
    top = stats.get_stats(now=NOW)["noisiest"]
    assert top[0] == {"name": "T1087 PowerShell discovery burst", "count": 3}
    assert top[1]["count"] == 1


def test_ai_quality_counts_decisions_and_corrections(triage):
    triage("20261219-005001", "T1070.003 PowerShell history cleared", "Medium", "Need more data", corrected=False)
    triage("20261219-005600", "T1070.003 PowerShell history cleared", "High", "Escalate", corrected=True)
    triage("20261219-010000", "Something new", None, "Need more data", status="no playbook for this alert: AI not asked")
    q = stats.get_stats(now=NOW)["ai_quality"]
    assert q["reports"] == 2 and q["Escalate"] == 1 and q["Need more data"] == 1
    assert q["corrected"] == 1 and q["corrected_pct"] == 50 and q["no_playbook"] == 1


def test_time_to_detect_leaves_out_replays_and_missing_times(triage):
    triage("20261219-005001", "T1070.003 PowerShell history cleared", "Medium", "Need more data", "2026-12-19 00:45:06")
    triage("20261219-011500", "T1070.003 PowerShell history cleared", "High", "Escalate", "2026-12-19 01:13:00")
    triage("20261219-012000", "T1033 Account discovery burst", "Medium", "Need more data", "2026-12-01 10:00:00")  # replay
    triage("20261219-012500", "Health - Host silent 15 min", "Medium", "Need more data")                       # no time
    result = stats.get_stats(now=NOW)
    names = [row["name"] for row in result["time_to_detect"]]
    assert names == ["T1070.003 PowerShell history cleared"]
    row = result["time_to_detect"][0]
    assert row["alerts"] == 2 and row["slowest"] == 4.9 and row["median"] == 3.5
    assert result["time_to_detect_overall"]["alerts"] == 2


def test_missing_database_says_so_instead_of_zeros(tmp_path, monkeypatch):
    monkeypatch.setattr(alerts, "DB_FILE", tmp_path / "nothing.db")
    assert "no triage database" in stats.get_stats(now=NOW)["problem"]
