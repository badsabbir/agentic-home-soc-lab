"""Detection health page for the SOC Console (2026-12-20).

"Is my alarm actually working?" One row per Splunk alarm: when it last ran, whether that run worked, how many
runs / cards / held-back runs in 24 hours, and the alarm's last card in the triage app.

Two read-only sources, nothing typed by a user reaches either:
  Splunk's own run log   one FIXED search (below), kept 2 minutes, shared by the page and the status light,
                         so the read-only account's 3-search limit stays safe
  the triage database    read-only, as on the Alerts page (alerts._connect)

States (worst first):
  silent   no run for longer than max(20 min, 2.5 x this alarm's usual gap), or its last run did not succeed
  no-host  its newest card had no host (2026-12-20, card #65: a broken copy of an alarm sent its own settings)
  ok
  retired  switched off on purpose (RETIRED below) - shown grey, never red
If Splunk does not answer, there are no rows and the light is "unknown": never green when we cannot tell.
"""
import statistics
import threading
import time
from datetime import datetime, timedelta

import alerts
from status import splunk_search

# 2026-12-20, first live run: "sourcetype=scheduler user=sabbir app=search" found NOTHING for the read-only
# account (as admin it worked) - those fields come from settings that account does not get. The account CAN read
# the lines (Hunt test: index=_internal "savedsearch_name", 24 h). So: find the lines by the word, and pull every
# value out with an explicit pattern (rex), depending on no extraction setting at all.
SEARCH = ('search index=_internal "savedsearch_name" earliest=-24h'
          ' | rex "savedsearch_name=\\"(?<savedsearch_name>[^\\"]*)\\""'
          ' | rex "\\buser=\\"?(?<owner>[^\\",]+)"'
          ' | rex "\\bstatus=(?<status>[a-z_]+)"'
          ' | rex "\\bresult_count=(?<result_count>\\d+)"'
          ' | rex "\\bsuppressed=(?<suppressed>\\d+)"'
          ' | rex "\\balert_actions=\\"(?<alert_actions>[^\\"]*)\\""'
          ' | search owner="sabbir" savedsearch_name=*'
          ' | table _time, savedsearch_name, status, result_count, suppressed, alert_actions')
MEMORY_SECONDS = 120
FLOOR = timedelta(minutes=20)
RHYTHM = 2.5
RETIRED = {"T1087 PowerShell discovery burst",     # switched off 2026-12-20, renamed "T1087 Discovery burst"
           "test with secret"}                     # a one-off test alarm (2026-11-25), never a real Splunk alarm
ORDER = {"silent": 0, "no-host": 1, "ok": 2, "retired": 3}

_memory = {"at": 0.0, "data": None}
_lock = threading.Lock()


def _now():
    return datetime.now()


def _when(text):
    """Splunk's time -> a plain local datetime (the console runs in the same zone). The export sends
    '2026-12-20 04:30:02.591 CET' (seen live 2026-12-20); the T form 2026-12-20T04:30:02... is read too."""
    return datetime.strptime(text[:19].replace("T", " "), "%Y-%m-%d %H:%M:%S")


def _readable(text):
    try:
        _when(text)
        return True
    except ValueError:
        return False


def _fmt(moment):
    return moment.strftime("%Y-%m-%d %H:%M:%S") if moment else None


def _stamp_time(stamp):
    try:
        return datetime.strptime(stamp, "%Y%m%d-%H%M%S")
    except (TypeError, ValueError):
        return None


def assess(runs, cards, now):
    """Scheduler rows + {alarm: {"stamp", "host"}} -> one row per alarm, worst first."""
    by_name = {}
    for run in runs:
        try:
            moment = _when(run.get("_time", ""))
        except ValueError:
            continue
        by_name.setdefault(run.get("savedsearch_name") or "?", []).append((moment, run))

    # When was Splunk itself off? A gap longer than FLOOR in which NO alarm ran at all = Splunk (or the whole
    # lab) was switched off. Alarms that last ran before it are judged from the moment Splunk came back, not
    # from their last run before the shutdown (live 2026-12-22: 15 "silent" after a lab restart until 04:10).
    every_run = sorted(moment for items in by_name.values() for moment, _ in items)
    came_back = None
    for before, after in zip(every_run, every_run[1:]):
        if after - before > FLOOR:
            came_back = after

    rows = []
    for name, items in by_name.items():
        items.sort(key=lambda pair: pair[0], reverse=True)
        last_time, last = items[0]
        gaps = [(a - b).total_seconds() for (a, _), (b, _) in zip(items, items[1:]) if a > b]
        allowed = max(FLOOR, timedelta(seconds=RHYTHM * statistics.median(gaps))) if gaps else FLOOR
        card = cards.get(name)
        card_host = (card or {}).get("host")
        no_host = card is not None and str(card_host or "").strip() in ("", "None", "null")

        if name in RETIRED:
            state, why = "retired", "switched off on purpose"
        elif last.get("status") != "success":
            state, why = "silent", f"last run: {last.get('status') or 'no status'}"
        elif came_back and last_time < came_back:
            back = came_back.strftime("%H:%M")
            if now - came_back > allowed:
                minutes = int((now - came_back).total_seconds() // 60)
                state, why = "silent", f"no run since Splunk came back at {back} ({minutes} min)"
            else:
                state, why = "ok", f"waiting for its first run since Splunk came back at {back}"
        elif now - last_time > allowed:
            minutes = int((now - last_time).total_seconds() // 60)
            state, why = "silent", f"no run for {minutes} min (allowed {int(allowed.total_seconds() // 60)})"
        elif no_host:
            state, why = "no-host", "its last card had no host - check the alarm's search"
        else:
            state, why = "ok", "running"

        rows.append({
            "name": name, "state": state, "why": why,
            "last_run": _fmt(last_time), "last_status": last.get("status") or "",
            "runs_24h": len(items),
            "results_24h": sum(int(r.get("result_count") or 0) for _, r in items if str(r.get("result_count") or "0").isdigit()),
            "fired_24h": sum(1 for _, r in items if "webhook" in (r.get("alert_actions") or "")),
            "held_back_24h": sum(1 for _, r in items if str(r.get("suppressed")) == "1"),
            "last_card": _fmt(_stamp_time((card or {}).get("stamp"))) if card else None,
            "last_card_host": (card_host if not no_host else "none") if card else None,
        })
    # An alarm that sent cards before but has NO run in the 24-hour log must not simply vanish
    # (review finding 2026-12-20: a switched-off alarm would be red for a day, then gone, and the light green).
    for name, card in cards.items():
        if name in by_name:
            continue
        rows.append({
            "name": name, "state": "retired" if name in RETIRED else "silent",
            "why": "switched off on purpose" if name in RETIRED else "no run in 24 hours (it sent cards before)",
            "last_run": None, "last_status": "", "runs_24h": 0, "results_24h": 0, "fired_24h": 0,
            "held_back_24h": 0, "last_card": _fmt(_stamp_time(card.get("stamp"))),
            "last_card_host": card.get("host") or "none",
        })
    rows.sort(key=lambda r: (ORDER.get(r["state"], 9), r["name"].lower()))
    return rows


def newest_cards():
    """{alarm name: {"stamp", "host"}} of each alarm's newest card, from the triage database (read-only)."""
    with alerts._connect() as connection:
        found = connection.execute(
            "SELECT a.alert_name, a.stamp, a.host FROM alerts a JOIN (SELECT alert_name, MAX(stamp) s FROM alerts"
            " GROUP BY alert_name) m ON a.alert_name = m.alert_name AND a.stamp = m.s").fetchall()
    return {r["alert_name"]: {"stamp": r["stamp"], "host": r["host"]} for r in found}


def get_health(force=False):
    with _lock:
        if not force and _memory["data"] and time.time() - _memory["at"] < MEMORY_SECONDS:
            return _memory["data"]
        checked = _fmt(_now())
        try:
            runs = splunk_search(SEARCH, timeout=45)
        except (RuntimeError, OSError) as trouble:
            data = {"rows": [], "checked_at": checked, "cards_problem": None,
                    "problem": str(trouble) if isinstance(trouble, RuntimeError) else "Splunk did not answer on port 8089."}
        else:
            try:
                cards, cards_problem = newest_cards(), None
            except Exception as trouble:        # a missing or busy database must not hide the run log
                cards, cards_problem = {}, f"triage database: {trouble}"
            readable = [r for r in runs if _readable(r.get("_time", ""))]
            if runs and not readable:      # never turn "could not read it" into "0 runs" (live bug 2026-12-20)
                data = {"rows": [], "checked_at": checked, "cards_problem": cards_problem,
                        "problem": f"cannot read the run log's times (e.g. {runs[0].get('_time', '')[:40]!r})"}
            else:
                data = {"rows": assess(readable, cards, _now()), "checked_at": checked,
                        "cards_problem": cards_problem, "problem": None}
        _memory.update(at=time.time(), data=data)
        return data


def status_light():
    """(state, detail) for the status bar's "Detections" light. Uses the same 2-minute memory as the page."""
    data = get_health()
    if data["problem"]:
        return "unknown", f"cannot tell: {data['problem']}"
    rows = [r for r in data["rows"] if r["state"] != "retired"]
    silent = [r["name"] for r in rows if r["state"] == "silent"]
    if silent:
        return "fail", f"{len(silent)} silent: " + ", ".join(silent[:3]) + (" ..." if len(silent) > 3 else "")
    if not rows:
        return "unknown", "no alarm runs seen in 24 hours"
    no_host = sum(1 for r in rows if r["state"] == "no-host")
    return "ok", f"{len(rows)} alarm(s) running, 0 silent" + (f", {no_host} card(s) without a host" if no_host else "")
