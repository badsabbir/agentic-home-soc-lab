"""Tests for the Hunt page's search builder and the Alerts drawer's "Show the logs around this" link.
No lab needed. Run: python -m pytest -q test_hunt.py"""
import time
from datetime import datetime

import pytest

import alerts
import hunt


def epoch(text):
    return int(time.mktime(datetime.strptime(text, "%Y-%m-%d %H:%M:%S").timetuple()))


def test_around_becomes_fixed_start_and_end_15_minutes_each_side():
    spl, problem = hunt.build({"index": "everything", "host": "win-target", "around": "2026-12-20 04:20:38"})
    assert problem is None
    e = epoch("2026-12-20 04:20:38")
    assert f"earliest={e - 900} latest={e + 900}" in spl
    assert "earliest=-" not in spl and "host=win-target" in spl


def test_without_around_the_time_list_still_works():
    spl, _ = hunt.build({"range": "1h"})
    assert "earliest=-1h" in spl and "latest=" not in spl


@pytest.mark.parametrize("bad", ["yesterday", "2026-12-20", "2026-12-20 04:20:38 | delete",
                                 "2026-13-40 99:99:99", "-15m", "2026-12-20T04:20:38"])
def test_anything_else_in_around_is_refused(bad):
    spl, problem = hunt.build({"around": bad})
    assert spl is None and "date and time" in problem


def test_link_for_win_target_uses_the_host_and_the_event_time():
    facts = "Alert: T1087 Discovery burst\ntime: 2026-12-20 04:20:38\nhost: win-target\n"
    assert alerts.jump("win-target", facts, "20261220-043004") == {
        "around": "2026-12-20 04:20:38", "host": "win-target", "ip": None, "index": "everything"}


def test_link_for_another_lab_machine_uses_its_ip():
    link = alerts.jump("siem", "time: 2026-12-20 05:23:27\n", "20261220-053000")
    assert link["host"] is None and link["ip"] == "192.168.50.30"


def test_link_without_event_time_uses_the_received_time():
    assert alerts.jump("kali", "", "20261220-053000")["around"] == "2026-12-20 05:30:00"


def test_link_for_an_unknown_or_odd_host_is_time_only():
    for host in (None, "None", "unknown host", "evil host; | delete"):
        link = alerts.jump(host, "", "20261220-053000")
        assert link["host"] is None and link["ip"] is None


def test_around_keeps_the_events_closest_to_the_moment_not_the_newest():
    """Live 2026-12-20: with "head 100" the window's LAST minute (noise 5379 at 02:00:58) filled the table and
    the moment itself (01:46:18) was not shown. Around-mode must keep the closest events, in time order."""
    spl, _ = hunt.build({"around": "2026-12-19 01:46:18", "limit": "100"})
    e = epoch("2026-12-19 01:46:18")
    assert f"| eval distance=abs(_time-{e}) | sort 0 distance | head 100 | sort 0 _time | table" in spl


def test_normal_hunt_still_shows_the_newest():
    spl, _ = hunt.build({"range": "1h", "limit": "50"})
    assert "| head 50 | table" in spl and "distance" not in spl
