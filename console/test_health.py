"""Automated tests for the Detection health page (console/health.py). No lab needed: Splunk's run log and the
triage database are faked. Run: python -m pytest -q test_health.py"""
import sqlite3
from datetime import datetime, timedelta

import pytest

import alerts
import health

NOW = datetime(2026, 12, 20, 6, 0, 0)


def runs(name, every_min, count, last_ago_min, status="success", fired_at=()):
    """Fake scheduler rows, newest first, one every `every_min` minutes."""
    out = []
    for i in range(count):
        t = NOW - timedelta(minutes=last_ago_min + i * every_min)
        out.append({"_time": t.strftime("%Y-%m-%dT%H:%M:%S.000+01:00"), "savedsearch_name": name,
                    "status": status if i == 0 else "success",
                    "result_count": "1" if i in fired_at else "0", "suppressed": "0",
                    "alert_actions": "webhook" if i in fired_at else ""})
    return out


def row(rows, name):
    return next(r for r in rows if r["name"] == name)


def test_regular_alarm_is_ok():
    r = row(health.assess(runs("A", 10, 20, 3), {}, NOW), "A")
    assert r["state"] == "ok" and r["runs_24h"] == 20


def test_alarm_quiet_for_30_min_every_10_is_silent():
    r = row(health.assess(runs("A", 10, 20, 30), {}, NOW), "A")
    assert r["state"] == "silent"


def test_alarm_every_5_min_quiet_for_15_is_ok_but_25_is_silent():
    # 2.5 x 5 = 12.5 minutes, below the 20-minute floor, so 20 minutes counts
    assert row(health.assess(runs("A", 5, 30, 15), {}, NOW), "A")["state"] == "ok"
    assert row(health.assess(runs("A", 5, 30, 25), {}, NOW), "A")["state"] == "silent"


def test_alarm_every_60_min_quiet_for_100_is_ok():
    # its own rhythm: 2.5 x 60 = 150 minutes allowed
    assert row(health.assess(runs("A", 60, 20, 100), {}, NOW), "A")["state"] == "ok"


def test_failed_last_run_is_silent():
    r = row(health.assess(runs("A", 10, 20, 3, status="skipped"), {}, NOW), "A")
    assert r["state"] == "silent" and "skipped" in r["why"]


def test_last_card_without_host_is_no_host():
    cards = {"A": {"stamp": "20261220-041002", "host": None}}
    r = row(health.assess(runs("A", 10, 20, 3, fired_at=(1,)), cards, NOW), "A")
    assert r["state"] == "no-host" and r["fired_24h"] == 1


def test_never_fired_alarm_is_ok():
    r = row(health.assess(runs("A", 10, 20, 3), {}, NOW), "A")
    assert r["state"] == "ok" and r["last_card"] is None


def test_retired_alarm_is_never_red():
    r = row(health.assess(runs("T1087 PowerShell discovery burst", 10, 5, 120), {}, NOW),
            "T1087 PowerShell discovery burst")
    assert r["state"] == "retired"


def test_single_run_uses_20_minute_floor():
    assert row(health.assess(runs("A", 10, 1, 15), {}, NOW), "A")["state"] == "ok"
    assert row(health.assess(runs("A", 10, 1, 21), {}, NOW), "A")["state"] == "silent"


def test_worst_rows_come_first():
    rows = health.assess(runs("B ok", 10, 5, 3) + runs("A silent", 10, 5, 40)
                         + runs("T1087 PowerShell discovery burst", 10, 5, 90), {}, NOW)
    assert [r["state"] for r in rows] == ["silent", "ok", "retired"]


@pytest.fixture
def fresh(monkeypatch, tmp_path):
    health._memory.update(at=0.0, data=None)
    db = tmp_path / "triage.db"
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE alerts (stamp TEXT PRIMARY KEY, alert_name TEXT, host TEXT)")
        c.execute("INSERT INTO alerts VALUES ('20261220-033000', 'A', 'win-target')")
        c.execute("INSERT INTO alerts VALUES ('20261220-041002', 'A', NULL)")
    monkeypatch.setattr(alerts, "DB_FILE", db)
    return db


def test_splunk_down_is_unknown_not_green(fresh, monkeypatch):
    def down(query, timeout=20):
        raise RuntimeError("Splunk did not answer")
    monkeypatch.setattr(health, "splunk_search", down)
    data = health.get_health(force=True)
    assert data["problem"] and data["rows"] == []
    assert health.status_light()[0] == "unknown"


def test_newest_card_is_read_from_the_triage_database(fresh, monkeypatch):
    monkeypatch.setattr(health, "splunk_search", lambda q, timeout=20: runs("A", 10, 5, 3, fired_at=(0,)))
    monkeypatch.setattr(health, "_now", lambda: NOW)
    r = row(health.get_health(force=True)["rows"], "A")
    assert r["last_card"] == "2026-12-20 04:10:02" and r["state"] == "no-host"
    assert health.status_light() == ("ok", "1 alarm(s) running, 0 silent, 1 card(s) without a host")


def test_missing_triage_db_keeps_rows(fresh, monkeypatch, tmp_path):
    monkeypatch.setattr(alerts, "DB_FILE", tmp_path / "nope.db")
    monkeypatch.setattr(health, "splunk_search", lambda q, timeout=20: runs("A", 10, 5, 3))
    monkeypatch.setattr(health, "_now", lambda: NOW)
    data = health.get_health(force=True)
    assert row(data["rows"], "A")["state"] == "ok" and data["cards_problem"]


def test_silent_alarm_turns_the_light_red(fresh, monkeypatch):
    monkeypatch.setattr(health, "splunk_search", lambda q, timeout=20: runs("A", 10, 5, 40))
    monkeypatch.setattr(health, "_now", lambda: NOW)
    health.get_health(force=True)
    assert health.status_light() == ("fail", "1 silent: A")


def test_one_search_for_page_and_light(fresh, monkeypatch):
    calls = []
    monkeypatch.setattr(health, "splunk_search", lambda q, timeout=20: calls.append(q) or runs("A", 10, 5, 3))
    health.get_health()
    health.status_light()
    health.get_health()
    assert len(calls) == 1
    assert calls[0].startswith('search index=_internal "savedsearch_name" earliest=-24h')
    assert 'search owner="sabbir"' in calls[0]           # only the lab owner's alarms, not Splunk's own searches


def test_alarm_that_stopped_over_a_day_ago_does_not_vanish():
    """Review finding: an alarm missing from the 24-hour run log but known from its cards stays red."""
    cards = {"Gone": {"stamp": "20261210-120000", "host": "win-target"},
             "T1087 PowerShell discovery burst": {"stamp": "20261219-014000", "host": "win-target"}}
    rows = health.assess(runs("A", 10, 20, 3), cards, NOW)
    gone = row(rows, "Gone")
    assert gone["state"] == "silent" and "24 hours" in gone["why"] and gone["runs_24h"] == 0
    assert gone["last_card"] == "2026-12-10 12:00:00"
    assert row(rows, "T1087 PowerShell discovery burst")["state"] == "retired"
    assert rows[0]["name"] == "Gone"


def test_real_splunk_time_format_is_read():
    """Live 2026-12-20: Splunk's export sends '2026-12-20 04:30:02.591 CET' (space, zone name), not the T form."""
    real = [{"_time": "2026-12-20 05:50:02.591 CET", "savedsearch_name": "T1105 Download command by a built-in tool",
             "status": "success", "result_count": "0", "suppressed": "0", "alert_actions": ""},
            {"_time": "2026-12-20 05:40:01.544 CET", "savedsearch_name": "T1105 Download command by a built-in tool",
             "status": "success", "result_count": "0", "suppressed": "0", "alert_actions": ""}]
    r = row(health.assess(real, {}, NOW), "T1105 Download command by a built-in tool")
    assert r["state"] == "ok" and r["runs_24h"] == 2 and r["last_run"] == "2026-12-20 05:50:02"


def test_rows_whose_times_cannot_be_read_are_never_shown_as_zero_runs(fresh, monkeypatch):
    bad = [{"_time": "yesterday-ish", "savedsearch_name": "A", "status": "success"}]
    monkeypatch.setattr(health, "splunk_search", lambda q, timeout=20: bad)
    data = health.get_health(force=True)
    assert data["problem"] and "time" in data["problem"]
    assert health.status_light()[0] == "unknown"


def _at(name, hh_mm, every=10, count=1):
    """Runs of one alarm ENDING at today's hh:mm, every `every` minutes, going back."""
    end = NOW.replace(hour=int(hh_mm[:2]), minute=int(hh_mm[3:]))
    return [{"_time": (end - timedelta(minutes=i * every)).strftime("%Y-%m-%d %H:%M:%S.000 CET"),
             "savedsearch_name": name, "status": "success", "result_count": "0", "suppressed": "0",
             "alert_actions": ""} for i in range(count)]


def test_lab_switched_off_is_not_silent_alarms():
    """Live 2026-12-22: lab stopped 03:39, started again; at 04:08 the page said 15 silent until the 04:10 runs.
    A gap where NO alarm ran = Splunk was off: count each alarm's wait from when Splunk came back."""
    now = NOW.replace(hour=4, minute=8)
    runs = (_at("Every 10", "03:30", 10, 12)          # last run before the shutdown
            + _at("Every 5", "03:35", 5, 20)           # also before the shutdown ...
            + _at("Every 5", "04:05", 5, 1))           # ... and back at 04:05 (Splunk came back)
    rows = health.assess(runs, {}, now)
    ten = row(rows, "Every 10")
    assert ten["state"] == "ok" and "came back at 04:05" in ten["why"]
    assert row(rows, "Every 5")["state"] == "ok"


def test_alarm_that_never_runs_after_splunk_came_back_still_turns_red():
    now = NOW.replace(hour=4, minute=45)
    runs = _at("Every 10", "03:30", 10, 12) + _at("Every 5", "04:40", 5, 8)    # Splunk back at 04:05
    assert row(health.assess(runs, {}, now), "Every 10")["state"] == "silent"
