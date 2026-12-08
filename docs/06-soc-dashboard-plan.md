# Phase 6 plan: the custom SOC dashboard (not built yet)

A single Splunk dashboard that an analyst actually works from, instead of typing searches by hand.
Written down 2026-12-08. Nothing here is built yet - this is the shape to build.

## Tab 1 - Overview
- Live logs panel (recent Sysmon / Suricata events, auto-refreshing)
- Alert counts: how many fired today, by detection name
- Host health: when each host last sent data (reuses the silent-host logic, which catches the
  recurring splunk-winevtlog failure on win-target)
- Deliberate empty space for panels Sabbir adds later

## Tab 2 - IP lookup
- A box to type an IP, and a Check button
- Calls the triage app's `/ip/{ip}` endpoint, which is ALREADY BUILT and tested:
  - AbuseIPDB (1,000 checks/day free) + VirusTotal (500/day, 4/min)
  - verdict: malicious / suspicious / clean, with `flagged_by` naming which vendors objected
  - refuses private and non-global addresses, 24h cache in the `ip_checks` table
  - uses its own LOOKUP_TOKEN, separate from the webhook secret
- Remember the 8.8.8.8 lesson: ONE vendor flagging something is usually a false positive, which is
  why the thresholds are >=2 VT vendors or an AbuseIPDB score of >=50, and why `flagged_by` is shown.
  A human reads the names and decides.

## Tab 3 - Hunt
Search the data on purpose, instead of waiting for an alert to fire. Hunting is how you find the
attack that no detection was written for yet.
- Enter a host, a user, or a process name, and a time range
- Show that thing's activity: processes it started, what started it, network connections, files created
- Starting points worth having as one-click searches:
  - all processes started by one parent (how the T1036.005 Caldera agent was spotted)
  - rare process names (seen on only one host, or only once)
  - PowerShell command lines, newest first
- Anything useful found here is a candidate for a NEW detection in detections/

## Principle
The dashboard answers "what is happening" (Overview), "is this IP bad" (IP lookup) and
"let me go looking" (Hunt). Alerts push to Discord; the dashboard is for pulling.

## Open items carried into Phase 6 (as of 2026-12-08)
- win-target's `splunk-winevtlog` helper keeps stopping while the service still shows Running and
  `_internal` logs still arrive. Workaround each time: `Restart-Service SplunkForwarder`.
  Mitigation applied: `sc.exe config SplunkForwarder start= delayed-auto`. ROOT CAUSE STILL UNKNOWN.
  The silent-host detection (every 5 min, using `max(_indextime)`) is what catches it.
- Startup helper script: still to write. Auto-starting the VMs is deliberately deferred.
- siem disk is down to about 6.8 GB free.
- siem and Kali both boot to a desktop they do not need. Switching them to `multi-user.target`
  (text-only) frees RAM; the laptop runs near 98% with all 5 VMs up.
- win-target's OpenSSH 9.5 raises a post-quantum warning. Update when convenient.
- Before recording any demo: remove the `badsa` Microsoft account from win-target (real name).

## After everything else
A playable, video-game-style animated demo of the whole lab - every workstation and what happens on
it. Agreed to build this LAST, once the project itself is finished.
