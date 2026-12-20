# Detection health page Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A `/detections` page and a status-bar light showing, per Splunk alarm, whether it is running, firing and sending usable cards.

**Architecture:** `console/health.py` runs ONE fixed Splunk search over the scheduler log (24 h, kept 2 min) and
reads the triage database read-only; a pure function turns both into rows with a state. `main.py` serves the
page (built from the Hunt page, like Live logs), `/api/detections`, and adds a "Detections" check to the status bar.

**Tech Stack:** Python 3.10, FastAPI, sqlite3 (read-only), Splunk export API via `status.splunk_search`, plain JS.

**Spec:** `docs/superpowers/specs/2026-12-20-detection-health-design.md`

## Global Constraints
- Splunk search fixed: `search index=_internal sourcetype=scheduler user=sabbir app=search earliest=-24h | table _time, savedsearch_name, status, result_count, suppressed, alert_actions`
- Memory: 120 seconds; one health search at a time (lock); the status-bar light calls `get_health()` too, so the page and the light share ONE search every 2 minutes at most.
- Silent = last run older than `max(20 min, 2.5 x median gap between this alarm's runs)`, or last run status != "success".
- No-host = the alarm's newest row in `alerts` (triage.db) has host NULL, "" or "None".
- RETIRED = {"T1087 PowerShell discovery burst"} -> state "retired", never red.
- Splunk not answering -> every state "unknown", never green; status light "unknown".
- Page text only via textContent.

## Review Focus
- An alarm with a single run in 24 h (no gap to measure) -> judged by the 20-minute floor only.
- An alarm that runs but never fires has no triage row -> "ok", last card "none yet", not "no host".
- Triage database missing/locked -> rows still shown, last-card column "unknown", no crash.
- Scheduler rows with status "skipped"/"continued" -> count as a run that did NOT succeed only if it is the newest.
- Names from Splunk are only displayed, never used in a search or file path.

---

### Task 1: health.py - assess runs and cards

**Files:** Create `console/health.py`, Test `console/test_health.py`

**Interfaces:** Produces `assess(runs: list[dict], cards: dict[str, dict], now: datetime) -> list[dict]` (rows:
`name, state, why, last_run, last_status, results_24h, runs_24h, fired_24h, held_back_24h, last_card, last_card_host`),
`get_health(force: bool=False) -> dict` (`{"rows": [...], "checked_at": str, "problem": str|None}`),
`status_light() -> tuple[str, str]` (state, detail) built from `get_health()` (memory or one fresh search).

- [ ] Step 1: tests `test_regular_alarm_is_ok`, `test_alarm_quiet_for_25_min_every_10_is_silent`,
  `test_alarm_every_5_min_quiet_for_15_is_silent` (2.5x gap > 20 min floor? 12.5 < 20 -> uses 20: quiet 25 -> silent, quiet 15 -> ok),
  `test_failed_last_run_is_silent`, `test_last_card_without_host_is_no_host`, `test_never_fired_alarm_is_ok`,
  `test_retired_alarm_is_never_red`, `test_single_run_uses_20_minute_floor`, `test_splunk_down_is_unknown_not_green`
  (monkeypatch `health.splunk_search` to raise RuntimeError), `test_missing_triage_db_keeps_rows`.
- [ ] Step 2: run `python3 -m pytest -q test_health.py` -> fails (no module).
- [ ] Step 3: implement; cards read with `alerts._connect()`:
  `SELECT a.alert_name, a.stamp, a.host FROM alerts a JOIN (SELECT alert_name, MAX(stamp) s FROM alerts GROUP BY alert_name) m ON a.alert_name=m.alert_name AND a.stamp=m.s`.
  Row order: red, yellow, ok, retired; then name.
- [ ] Step 4: tests pass. Step 5: commit.

### Task 2: page, API, status light

**Files:** Modify `console/main.py`, `console/status.py`, `console/console.css`; Create `console/health.js`

**Interfaces:** Consumes `health.get_health`, `health.status_light`.

- [ ] Step 1: `/detections` page built from HUNT_PAGE (same trick as LOGS_PAGE), rail icon after Live logs on
  every page; table columns: Alarm, State, Why, Last run, Runs / Fired / Held back (24 h), Last card (host);
  refresh every 120 s; `/api/detections` (login required); `health.js` in STATIC_FILES.
- [ ] Step 2: `status.py` gets `check_detections()` -> `result("Detections", *health.status_light())`, added to
  the checks list; detail e.g. "16 alarms running, 0 silent".
- [ ] Step 3: browser check with fake Splunk + fake triage DB (screenshot); existing tests still pass.
- [ ] Step 4: commit; docs/06 + README updated.
