# "Show the logs around this" - short design (2026-12-20)

**Why:** jumping from an alarm to the raw logs around it is the most common SOC L1 move; today the filters are
typed by hand. **Goal:** one button in the Alerts drawer opens Hunt filled in and runs it. **Non-goal:** new
Splunk rights, Live logs changes. **Anti-goal:** any typed or report text reaching Splunk unchecked.

**Approaches:** (1) Live logs - only "last X", rejected; (2) **Hunt with a new checked `around` option**, chosen.

**Rules:** time = the report's event time (`time:` line in the facts), else the received stamp; window
+-15 minutes as fixed earliest/latest (epoch). win-target -> host filter; another lab machine -> its lab.json IP
(Suricata stores everything under ai-mw); unknown host -> time only. Index "everything". `around` must parse
as `YYYY-MM-DD HH:MM:SS`, otherwise refused. Plan: Task 1 Hunt `around` (tests), Task 2 drawer button + Hunt
page reads the link (browser check).
