"""SOC Console - step 3: login, system status bar and the Overview page.

Nothing is shown without logging in (except /health, which only says the app is alive).
The password is never stored: .env holds only its scrypt hash (made by make_password.py).
"""
import hashlib
import hmac
import logging
import os
import time
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.middleware.sessions import SessionMiddleware

from alerts import get_alerts, report_for
from ask import ask as ask_ai, forget as forget_chat, history as chat_history, new_chat_id
from cases import get_cases
from isolation import get_decisions
from hunt import run as run_hunt
import health as detection_health   # not "health": main.py has a /health function of that name
import logs as live_logs
from iplookup import lookup, recent_lookups
from overview import get_overview
from status import get_status
import lab
from machine import all_hosts, details as machine_details
from chatlookup import lookup as chat_lookup
import admin
import demo
import mitre
import ask as ask_module
from status import SPLUNK_FINGERPRINT

HERE = Path(__file__).parent
load_dotenv(HERE / ".env")
PASSWORD_HASH = os.environ.get("CONSOLE_PASSWORD_HASH", "")
SESSION_SECRET = os.environ.get("CONSOLE_SESSION_SECRET", "")
if not PASSWORD_HASH.startswith("scrypt:") or len(SESSION_SECRET) < 32:
    # Fail closed: without a password and a session key, refuse to start at all.
    raise RuntimeError("Login not set up in .env - run make_password.py first")

log = logging.getLogger("uvicorn.error")
MAX_FAILS = 5                  # wrong passwords in a row...
LOCK_SECONDS = 5 * 60          # ...lock the login for 5 minutes
_fails = {"count": 0, "locked_until": 0.0}

app = FastAPI(title="SOC Console", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET,     # signs the cookie, so nobody can forge one
    session_cookie="soc_console",
    max_age=8 * 60 * 60,           # logged out automatically after 8 hours
    same_site="strict",            # the cookie is never sent when another website links here
    https_only=True,               # the cookie is only ever sent over HTTPS
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    """Extra browser protections on every page."""
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


def password_ok(password: str) -> bool:
    """Hash what was typed the same way, then compare in constant time. A password changed on the
    Admin page (data/password.hash) wins over the one in .env."""
    return admin.matches(password, admin.current_hash(PASSWORD_HASH))


def logged_in(request: Request) -> bool:
    # "ep" = the session number this login got. Changing the password or "sign out everywhere else"
    # raises the number, so every older session stops working at once.
    return request.session.get("user") == "sabbir" and request.session.get("ep") == admin.epoch()


STYLE = """
.box{max-width:370px;padding:44px 38px;margin:9vh auto;background:#101d1c;border:1px solid #1d3330;
  border-radius:14px}
.box h1{font-size:22px;margin:0 0 18px}
label{font-size:13px;color:#7e9a96}
input{font-size:15px;padding:9px 11px;width:100%;margin-top:6px;background:#071211;
  border:1px solid #1d3330;border-radius:8px;color:#ddeae8}
.box button{margin-top:16px;font-size:15px;padding:9px 18px;background:#2ee6c5;color:#052220;
  border:none;border-radius:8px;font-weight:700;cursor:pointer}
.err{color:#ff7b72;min-height:20px;margin:0}
.sub-note{color:#7e9a96;font-size:13px;margin:0 0 12px}
.back{margin:18px 0 0;font-size:13px}.back a{color:#2ee6c5}
"""

STATUS_BAR = """<script src="/static/status.js" defer></script><script src="/static/usermenu.js" defer></script>"""   # defer: run once the page (and its badge) exists


def page(title: str, body: str, with_status: bool = False) -> HTMLResponse:
    top = STATUS_BAR if with_status else ""
    return HTMLResponse(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<link rel="stylesheet" href="/static/console.css"><style>{STYLE}</style></head>
<body>{top}{body}</body></html>""")


ICONS_AND_NAV = None   # the rail, top bar and both boards are built below

OVERVIEW_PAGE = """<div class="shell">
<nav class="rail">
  <div class="logo">S</div>
  <a class="on" href="/" title="Overview"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg></a>
  <a class="" href="/alerts" title="Alerts"><svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19L12 3z"/><line x1="12" y1="9.5" x2="12" y2="14"/><circle cx="12" cy="17" r=".6"/></svg></a>
  <a class="" href="/cases" title="Cases"><svg viewBox="0 0 24 24"><path d="M3 7h6l2 2h10v10H3z"/></svg></a>
  <a class="" href="/ip-lookup" title="IP lookup"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z"/></svg></a>
  <a class="" href="/hosts" title="Hosts"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".7"/><circle cx="7" cy="17" r=".7"/></svg></a>
  <a class="" href="/hunt" title="Hunt"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg></a>
  <a class="" href="/logs" title="Live logs"><svg viewBox="0 0 24 24"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="14" y2="18"/><circle cx="19" cy="18" r="1.2"/></svg></a>
  <a class="" href="/detections" title="Detection health"><svg viewBox="0 0 24 24"><path d="M3 12h4l2-5 4 10 2-5h6"/></svg></a>
  <a class="" href="/mitre" title="MITRE ATT&amp;CK coverage"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><circle cx="12" cy="12" r=".9"/></svg></a>
  <a class="" href="#" data-open-demo title="Demo - launch a simulated attack (Admin only)"><svg viewBox="0 0 24 24"><path d="M7 4.5v15l12-7.5z"/></svg></a>
  <div class="spacer"></div>
  <a class="" href="#" data-open-chat title="Ask the AI (opens the chat)"><svg viewBox="0 0 24 24"><path d="M12 3l2.1 5.4L19.5 10l-5.4 2.1L12 17.5l-2.1-5.4L4.5 10l5.4-1.6z"/></svg></a>
</nav>
<div>
  <div class="topbar">
    <span class="chip">Lab: <b>192.168.50.0/24</b></span>
    <span class="chip">Range: <b>Last 24 hours</b></span>
    <span class="chip">Indexes: <b>sysmon + wineventlog</b></span>
    <span class="grow"></span>
    <form class="searchbox" method="get" action="/hunt" title="Search the logs - opens the Hunt page">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#7e9a96" stroke-width="2">
        <circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg>
      <input type="text" name="keyword" placeholder="Search the logs (e.g. powershell)" maxlength="80"
             autocomplete="off" aria-label="Search the logs">
    </form>
    <span id="overall">checking...</span>
    <span id="checked-at"></span>
    <button class="iconbtn" id="check-now" type="button">Check now</button>
    <div class="usermenu">
      <button class="avatar" type="button" id="user-btn" aria-haspopup="true" aria-expanded="false"
              title="Menu">S</button>
      <div class="usermenu-list" id="user-menu" hidden>
        <div class="um-head">Signed in as <b>sabbir</b></div>
        <a href="/admin">Admin panel<span>asks for your password</span></a>
        <form method="post" action="/logout"><button type="submit">Log out</button></form>
      </div>
    </div>
  </div>
  <ul id="checks"></ul>
  <div id="ov-problems" class="problems" style="display:none"></div>

  <div class="board">
    <section class="hero">
      <h1>Security Operations Center</h1>
      <p class="sub">Live lab telemetry &middot; <span id="ov-generated">loading...</span></p>
      <div id="map"></div>
    </section>

    <aside class="side">
      <div class="card">
        <h2>Live event rate</h2>
        <div class="gauge" id="ov-gauge"></div>
      </div>
      <div class="card trend">
        <h2>Event volume <span class="note">last 24 h</span></h2>
        <div class="headline" id="ov-volume"></div>
        <div id="ov-trend"></div>
      </div>
      <div class="card">
        <h2>What the events are <span class="note">Sysmon, 24 h</span></h2>
        <div class="mix" id="ov-mix"></div>
        <ul class="bars" id="ov-codes"></ul>
      </div>
      <div class="card">
        <h2>Busiest hosts <span class="note">24 h</span></h2>
        <ul class="bars" id="ov-hosts"></ul>
      </div>
      <div class="card">
        <h2>Alert triage <span class="note">from the triage app</span></h2>
        <div class="mix" id="ov-triage"></div>
        <a class="iris-link" href="/alerts">Open the Alerts page</a>
      </div>
    </aside>

    <section class="tiles" id="ov-tiles"></section>

    <section class="card sparkcard">
      <h2>Event activity <span class="note">24 h</span></h2>
      <div id="spark"></div>
      <div class="row"><span id="spark-from"></span><span id="spark-to"></span></div>
    </section>

    <section class="card load">
      <h2>Load sequence <span class="note">last 60 minutes</span></h2>
      <div class="headline" id="ov-load-head"></div>
      <div id="load-chart"></div>
    </section>
  </div>

  <section class="card bottom">
    <h2>Recent Sysmon events <span class="note">last hour</span></h2>
    <table class="events">
      <thead><tr><th>Time</th><th>Host</th><th>Event</th><th>Program</th></tr></thead>
      <tbody id="ov-recent-body"></tbody>
    </table>
    <p class="later">Numbers on this page come from Splunk and from the triage app's own database,
      read-only. Nothing here is estimated.</p>
  </section>

</div>
</div>
<div class="bot" id="bot">
  <section class="bot-panel" id="bot-panel" hidden>
    <header class="bot-head">
      <strong>Ask the AI</strong>
      <span class="muted">llama3.1 on ai-mw &middot; nothing leaves the lab</span>
      <button class="iconbtn" id="bot-new" type="button" title="Forget this chat">New chat</button>
      <button class="iconbtn" id="bot-close" type="button">Close</button>
    </header>
    <div class="bot-log" id="bot-log"></div>
    <form class="bot-form" id="bot-form">
      <input type="text" id="bot-input" placeholder="Is anything wrong right now?" autocomplete="off">
      <button type="submit" id="bot-send">Ask</button>
    </form>
  </section>
  <button class="bot-button" id="bot-button" type="button" title="Ask the AI">
    <svg viewBox="0 0 120 120" aria-hidden="true">
      <ellipse class="m-ring" cx="60" cy="103" rx="29" ry="6"/>
      <g class="m-body">
        <path class="m-fin" d="M31 33 l5 -19 7 2 -4 20 z"/>
        <path class="m-fin" d="M89 33 l-5 -19 -7 2 4 20 z"/>
        <ellipse class="m-arm" cx="21" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-arm" cx="99" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-shell" cx="60" cy="58" rx="33" ry="31"/>
        <ellipse class="m-visor" cx="60" cy="52" rx="26" ry="19"/>
        <path class="m-eye" d="M47 55 q6 -9 12 0"/>
        <path class="m-eye" d="M61 55 q6 -9 12 0"/>
        <path class="m-chin" d="M46 76 q14 16 28 0 z"/>
      </g>
    </svg>
  </button>
</div>
<script src="/static/machinecard.js"></script>
<script src="/static/overview.js"></script>
<script src="/static/bubble.js"></script>
<script src="/static/demo.js"></script>"""

IP_CHIPS = """    <span class="chip">Asks: <b>AbuseIPDB + VirusTotal</b></span>
    <span class="chip">Through: <b>the triage app</b></span>
    <span class="chip">Answers kept: <b>24 hours</b></span>"""

IP_BOARD = """  <div class="alertwrap">
    <section class="card">
      <h2>Look up a public IP address</h2>
      <form id="ip-form" class="ipform">
        <input type="text" id="ip-input" placeholder="e.g. 45.83.66.12" autocomplete="off" required>
        <button type="submit" id="ip-go">Check</button>
        <span class="muted" id="ip-state"></span>
      </form>
      <p class="later">Lab and private addresses (192.168.x, 10.x, 127.x) are refused on purpose:
        they are never sent to an outside service, and no outside service knows anything about them.</p>
    </section>

    <section class="card" id="ip-result" style="display:none"></section>

    <section class="card">
      <h2>Already checked <span class="note" id="ip-recent-note"></span></h2>
      <table class="events">
        <thead><tr><th>Address</th><th>Verdict</th><th>Checked</th></tr></thead>
        <tbody id="ip-recent-body"></tbody>
      </table>
      <p class="later">Straight from the triage app's own 24-hour cache - looking at this list asks
        nobody anything.</p>
    </section>
  </div>
"""

ALERTS_PAGE = """<div class="shell">
<nav class="rail">
  <div class="logo">S</div>
  <a class="" href="/" title="Overview"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg></a>
  <a class="on" href="/alerts" title="Alerts"><svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19L12 3z"/><line x1="12" y1="9.5" x2="12" y2="14"/><circle cx="12" cy="17" r=".6"/></svg></a>
  <a class="" href="/cases" title="Cases"><svg viewBox="0 0 24 24"><path d="M3 7h6l2 2h10v10H3z"/></svg></a>
  <a class="" href="/ip-lookup" title="IP lookup"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z"/></svg></a>
  <a class="" href="/hosts" title="Hosts"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".7"/><circle cx="7" cy="17" r=".7"/></svg></a>
  <a class="" href="/hunt" title="Hunt"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg></a>
  <a class="" href="/logs" title="Live logs"><svg viewBox="0 0 24 24"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="14" y2="18"/><circle cx="19" cy="18" r="1.2"/></svg></a>
  <a class="" href="/detections" title="Detection health"><svg viewBox="0 0 24 24"><path d="M3 12h4l2-5 4 10 2-5h6"/></svg></a>
  <a class="" href="/mitre" title="MITRE ATT&amp;CK coverage"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><circle cx="12" cy="12" r=".9"/></svg></a>
  <a class="" href="#" data-open-demo title="Demo - launch a simulated attack (Admin only)"><svg viewBox="0 0 24 24"><path d="M7 4.5v15l12-7.5z"/></svg></a>
  <div class="spacer"></div>
  <a class="" href="#" data-open-chat title="Ask the AI (opens the chat)"><svg viewBox="0 0 24 24"><path d="M12 3l2.1 5.4L19.5 10l-5.4 2.1L12 17.5l-2.1-5.4L4.5 10l5.4-1.6z"/></svg></a>
</nav>
<div>
  <div class="topbar">
    <span class="chip">Source: <b>triage app (read-only)</b></span>
    <span class="chip">Showing: <b>the 60 newest alerts</b></span>
    <span class="chip">AI: <b>local Ollama</b></span>
    <span class="grow"></span>
    <form class="searchbox" method="get" action="/hunt" title="Search the logs - opens the Hunt page">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#7e9a96" stroke-width="2">
        <circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg>
      <input type="text" name="keyword" placeholder="Search the logs (e.g. powershell)" maxlength="80"
             autocomplete="off" aria-label="Search the logs">
    </form>
    <span id="overall">checking...</span>
    <span id="checked-at"></span>
    <button class="iconbtn" id="check-now" type="button">Check now</button>
    <div class="usermenu">
      <button class="avatar" type="button" id="user-btn" aria-haspopup="true" aria-expanded="false"
              title="Menu">S</button>
      <div class="usermenu-list" id="user-menu" hidden>
        <div class="um-head">Signed in as <b>sabbir</b></div>
        <a href="/admin">Admin panel<span>asks for your password</span></a>
        <form method="post" action="/logout"><button type="submit">Log out</button></form>
      </div>
    </div>
  </div>
  <ul id="checks"></ul>
  <div id="al-problem" class="problems" style="display:none"></div>

  <div class="alertwrap">
    <section class="tiles alert-tiles" id="al-tiles"></section>

    <section class="card" id="al-stats-card">
      <h2>Numbers <span class="note">from the triage app's own records, last 14 days</span></h2>
      <div class="stats-grid">
        <div class="stats-box"><h3>Alerts per day</h3><div id="st-days" class="st-days"></div>
          <div class="st-legend"><span class="sw sw-high"></span>High <span class="sw sw-medium"></span>Medium
            <span class="sw sw-low"></span>Low <span class="sw sw-none"></span>no AI severity</div></div>
        <div class="stats-box"><h3>Which alarms fire most <span class="note">last 7 days</span></h3>
          <div id="st-noisy"></div></div>
        <div class="stats-box"><h3>AI quality</h3><div id="st-ai"></div></div>
        <div class="stats-box"><h3>Time to detect <span class="note">from the event to the alarm</span></h3>
          <div id="st-detect"></div></div>
      </div>
    </section>

    <section class="card">
      <h2>Alerts <span class="note" id="al-generated">loading...</span></h2>
      <table class="events alerts-table">
        <thead><tr><th>When</th><th>Alert</th><th>Host</th><th>AI severity</th>
          <th>AI decision</th><th>State</th><th>Bot decision</th><th>IRIS</th></tr></thead>
        <tbody id="al-body"></tbody>
      </table>
      <p class="later">Click a row to read the AI's full report. Isolation state still lives with the
        Discord bot on case-bot; it arrives here in step 4b.</p>
    </section>
  </div>

  <aside class="drawer" id="al-drawer">
    <div class="drawer-head">
      <h2 id="al-drawer-title">Report</h2>
      <button class="iconbtn" id="al-close" type="button">Close</button>
    </div>
    <div id="al-drawer-body"></div>
  </aside>

</div>
</div>
<div class="bot" id="bot">
  <section class="bot-panel" id="bot-panel" hidden>
    <header class="bot-head">
      <strong>Ask the AI</strong>
      <span class="muted">llama3.1 on ai-mw &middot; nothing leaves the lab</span>
      <button class="iconbtn" id="bot-new" type="button" title="Forget this chat">New chat</button>
      <button class="iconbtn" id="bot-close" type="button">Close</button>
    </header>
    <div class="bot-log" id="bot-log"></div>
    <form class="bot-form" id="bot-form">
      <input type="text" id="bot-input" placeholder="Is anything wrong right now?" autocomplete="off">
      <button type="submit" id="bot-send">Ask</button>
    </form>
  </section>
  <button class="bot-button" id="bot-button" type="button" title="Ask the AI">
    <svg viewBox="0 0 120 120" aria-hidden="true">
      <ellipse class="m-ring" cx="60" cy="103" rx="29" ry="6"/>
      <g class="m-body">
        <path class="m-fin" d="M31 33 l5 -19 7 2 -4 20 z"/>
        <path class="m-fin" d="M89 33 l-5 -19 -7 2 4 20 z"/>
        <ellipse class="m-arm" cx="21" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-arm" cx="99" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-shell" cx="60" cy="58" rx="33" ry="31"/>
        <ellipse class="m-visor" cx="60" cy="52" rx="26" ry="19"/>
        <path class="m-eye" d="M47 55 q6 -9 12 0"/>
        <path class="m-eye" d="M61 55 q6 -9 12 0"/>
        <path class="m-chin" d="M46 76 q14 16 28 0 z"/>
      </g>
    </svg>
  </button>
</div>
<script src="/static/alerts.js"></script>
<script src="/static/bubble.js"></script>
<script src="/static/demo.js"></script>"""

IP_PAGE = """<div class="shell">
<nav class="rail">
  <div class="logo">S</div>
  <a class="" href="/" title="Overview"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg></a>
  <a class="" href="/alerts" title="Alerts"><svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19L12 3z"/><line x1="12" y1="9.5" x2="12" y2="14"/><circle cx="12" cy="17" r=".6"/></svg></a>
  <a class="" href="/cases" title="Cases"><svg viewBox="0 0 24 24"><path d="M3 7h6l2 2h10v10H3z"/></svg></a>
  <a class="on" href="/ip-lookup" title="IP lookup"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z"/></svg></a>
  <a class="" href="/hosts" title="Hosts"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".7"/><circle cx="7" cy="17" r=".7"/></svg></a>
  <a class="" href="/hunt" title="Hunt"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg></a>
  <a class="" href="/logs" title="Live logs"><svg viewBox="0 0 24 24"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="14" y2="18"/><circle cx="19" cy="18" r="1.2"/></svg></a>
  <a class="" href="/detections" title="Detection health"><svg viewBox="0 0 24 24"><path d="M3 12h4l2-5 4 10 2-5h6"/></svg></a>
  <a class="" href="/mitre" title="MITRE ATT&amp;CK coverage"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><circle cx="12" cy="12" r=".9"/></svg></a>
  <a class="" href="#" data-open-demo title="Demo - launch a simulated attack (Admin only)"><svg viewBox="0 0 24 24"><path d="M7 4.5v15l12-7.5z"/></svg></a>
  <div class="spacer"></div>
  <a class="" href="#" data-open-chat title="Ask the AI (opens the chat)"><svg viewBox="0 0 24 24"><path d="M12 3l2.1 5.4L19.5 10l-5.4 2.1L12 17.5l-2.1-5.4L4.5 10l5.4-1.6z"/></svg></a>
</nav>
<div>
  <div class="topbar">
    <span class="chip">Asks: <b>AbuseIPDB + VirusTotal</b></span>
    <span class="chip">Through: <b>the triage app</b></span>
    <span class="chip">Answers kept: <b>24 hours</b></span>
    <span class="grow"></span>
    <form class="searchbox" method="get" action="/hunt" title="Search the logs - opens the Hunt page">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#7e9a96" stroke-width="2">
        <circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg>
      <input type="text" name="keyword" placeholder="Search the logs (e.g. powershell)" maxlength="80"
             autocomplete="off" aria-label="Search the logs">
    </form>
    <span id="overall">checking...</span>
    <span id="checked-at"></span>
    <button class="iconbtn" id="check-now" type="button">Check now</button>
    <div class="usermenu">
      <button class="avatar" type="button" id="user-btn" aria-haspopup="true" aria-expanded="false"
              title="Menu">S</button>
      <div class="usermenu-list" id="user-menu" hidden>
        <div class="um-head">Signed in as <b>sabbir</b></div>
        <a href="/admin">Admin panel<span>asks for your password</span></a>
        <form method="post" action="/logout"><button type="submit">Log out</button></form>
      </div>
    </div>
  </div>
  <ul id="checks"></ul>
  <div class="alertwrap">
    <section class="card">
      <h2>Look up a public IP address</h2>
      <form id="ip-form" class="ipform">
        <input type="text" id="ip-input" placeholder="e.g. 45.83.66.12" autocomplete="off" required>
        <button type="submit" id="ip-go">Check</button>
        <span class="muted" id="ip-state"></span>
      </form>
      <p class="later">Lab and private addresses (192.168.x, 10.x, 127.x) are refused on purpose:
        they are never sent to an outside service, and no outside service knows anything about them.</p>
    </section>

    <section class="card" id="ip-result" style="display:none"></section>

    <section class="card">
      <h2>Already checked <span class="note" id="ip-recent-note"></span></h2>
      <table class="events">
        <thead><tr><th>Address</th><th>Verdict</th><th>Checked</th></tr></thead>
        <tbody id="ip-recent-body"></tbody>
      </table>
      <p class="later">Straight from the triage app's own 24-hour cache - looking at this list asks
        nobody anything.</p>
    </section>
  </div>

</div>
</div>
<div class="bot" id="bot">
  <section class="bot-panel" id="bot-panel" hidden>
    <header class="bot-head">
      <strong>Ask the AI</strong>
      <span class="muted">llama3.1 on ai-mw &middot; nothing leaves the lab</span>
      <button class="iconbtn" id="bot-new" type="button" title="Forget this chat">New chat</button>
      <button class="iconbtn" id="bot-close" type="button">Close</button>
    </header>
    <div class="bot-log" id="bot-log"></div>
    <form class="bot-form" id="bot-form">
      <input type="text" id="bot-input" placeholder="Is anything wrong right now?" autocomplete="off">
      <button type="submit" id="bot-send">Ask</button>
    </form>
  </section>
  <button class="bot-button" id="bot-button" type="button" title="Ask the AI">
    <svg viewBox="0 0 120 120" aria-hidden="true">
      <ellipse class="m-ring" cx="60" cy="103" rx="29" ry="6"/>
      <g class="m-body">
        <path class="m-fin" d="M31 33 l5 -19 7 2 -4 20 z"/>
        <path class="m-fin" d="M89 33 l-5 -19 -7 2 4 20 z"/>
        <ellipse class="m-arm" cx="21" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-arm" cx="99" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-shell" cx="60" cy="58" rx="33" ry="31"/>
        <ellipse class="m-visor" cx="60" cy="52" rx="26" ry="19"/>
        <path class="m-eye" d="M47 55 q6 -9 12 0"/>
        <path class="m-eye" d="M61 55 q6 -9 12 0"/>
        <path class="m-chin" d="M46 76 q14 16 28 0 z"/>
      </g>
    </svg>
  </button>
</div>
<script src="/static/iplookup.js"></script>
<script src="/static/bubble.js"></script>
<script src="/static/demo.js"></script>"""

HUNT_PAGE = """<div class="shell">
<nav class="rail">
  <div class="logo">S</div>
  <a class="" href="/" title="Overview"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg></a>
  <a class="" href="/alerts" title="Alerts"><svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19L12 3z"/><line x1="12" y1="9.5" x2="12" y2="14"/><circle cx="12" cy="17" r=".6"/></svg></a>
  <a class="" href="/cases" title="Cases"><svg viewBox="0 0 24 24"><path d="M3 7h6l2 2h10v10H3z"/></svg></a>
  <a class="" href="/ip-lookup" title="IP lookup"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z"/></svg></a>
  <a class="" href="/hosts" title="Hosts"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".7"/><circle cx="7" cy="17" r=".7"/></svg></a>
  <a class="on" href="/hunt" title="Hunt"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg></a>
  <a class="" href="/logs" title="Live logs"><svg viewBox="0 0 24 24"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="14" y2="18"/><circle cx="19" cy="18" r="1.2"/></svg></a>
  <a class="" href="/detections" title="Detection health"><svg viewBox="0 0 24 24"><path d="M3 12h4l2-5 4 10 2-5h6"/></svg></a>
  <a class="" href="/mitre" title="MITRE ATT&amp;CK coverage"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><circle cx="12" cy="12" r=".9"/></svg></a>
  <a class="" href="#" data-open-demo title="Demo - launch a simulated attack (Admin only)"><svg viewBox="0 0 24 24"><path d="M7 4.5v15l12-7.5z"/></svg></a>
  <div class="spacer"></div>
  <a class="" href="#" data-open-chat title="Ask the AI (opens the chat)"><svg viewBox="0 0 24 24"><path d="M12 3l2.1 5.4L19.5 10l-5.4 2.1L12 17.5l-2.1-5.4L4.5 10l5.4-1.6z"/></svg></a>
</nav>
<div>
  <div class="topbar">
    <span class="chip">Account: <b>svc_console (read-only)</b></span>
    <span class="chip">Can read: <b>sysmon, wineventlog, suricata, _internal</b></span>
    <span class="chip">Can change: <b>nothing</b></span>
    <span class="grow"></span>
    <form class="searchbox" method="get" action="/hunt" title="Search the logs - opens the Hunt page">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#7e9a96" stroke-width="2">
        <circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg>
      <input type="text" name="keyword" placeholder="Search the logs (e.g. powershell)" maxlength="80"
             autocomplete="off" aria-label="Search the logs">
    </form>
    <span id="overall">checking...</span>
    <span id="checked-at"></span>
    <button class="iconbtn" id="check-now" type="button">Check now</button>
    <div class="usermenu">
      <button class="avatar" type="button" id="user-btn" aria-haspopup="true" aria-expanded="false"
              title="Menu">S</button>
      <div class="usermenu-list" id="user-menu" hidden>
        <div class="um-head">Signed in as <b>sabbir</b></div>
        <a href="/admin">Admin panel<span>asks for your password</span></a>
        <form method="post" action="/logout"><button type="submit">Log out</button></form>
      </div>
    </div>
  </div>
  <ul id="checks"></ul>
  <div class="alertwrap">
    <section class="card">
      <h2>Build a search</h2>
      <form id="h-form" class="huntform">
        <label>Index
          <select id="h-index">
            <option value="both">sysmon + wineventlog</option>
            <option value="sysmon">sysmon</option>
            <option value="wineventlog">wineventlog</option>
            <option value="_internal">_internal (forwarder health)</option>
            <option value="suricata_alerts">suricata - network alerts only</option>
            <option value="suricata">suricata - all network events</option>
            <option value="everything">everything (sysmon + wineventlog + suricata)</option>
          </select></label>
        <label>Time
          <select id="h-range">
            <option value="15m">last 15 minutes</option>
            <option value="1h">last hour</option>
            <option value="4h">last 4 hours</option>
            <option value="24h" selected>last 24 hours</option>
            <option value="7d">last 7 days</option>
            <option value="around" id="h-around-opt" hidden></option>
          </select></label>
        <label>Host <input type="text" id="h-host" placeholder="win-target" autocomplete="off"></label>
        <label>IP address <input type="text" id="h-ip" placeholder="192.168.50.50" autocomplete="off"></label>
        <label>Event code <input type="text" id="h-code" placeholder="1" autocomplete="off"></label>
        <label>Keyword <input type="text" id="h-keyword" placeholder="powershell" autocomplete="off"></label>
        <label>Rows
          <select id="h-limit">
            <option value="50">50</option>
            <option value="100" selected>100</option>
            <option value="200">200</option>
          </select></label>
        <button type="submit" id="h-go">Run</button>
        <span class="muted" id="h-state"></span>
      </form>
      <div class="spl"><span class="k">The search that was sent to Splunk</span>
        <code id="h-spl">press Run and the exact search appears here</code></div>
      <p class="later">Nothing you type is sent to Splunk as it is. The console builds the search from
        checked pieces, and the account behind it can only read sysmon, wineventlog, suricata and _internal.</p>
    </section>

    <section class="card">
      <h2>Results <span class="note" id="h-note"></span></h2>
      <div class="scroll">
        <table class="events hunt-table">
          <thead id="h-head"></thead>
          <tbody id="h-body"></tbody>
        </table>
      </div>
    </section>
  </div>

</div>
</div>
<div class="bot" id="bot">
  <section class="bot-panel" id="bot-panel" hidden>
    <header class="bot-head">
      <strong>Ask the AI</strong>
      <span class="muted">llama3.1 on ai-mw &middot; nothing leaves the lab</span>
      <button class="iconbtn" id="bot-new" type="button" title="Forget this chat">New chat</button>
      <button class="iconbtn" id="bot-close" type="button">Close</button>
    </header>
    <div class="bot-log" id="bot-log"></div>
    <form class="bot-form" id="bot-form">
      <input type="text" id="bot-input" placeholder="Is anything wrong right now?" autocomplete="off">
      <button type="submit" id="bot-send">Ask</button>
    </form>
  </section>
  <button class="bot-button" id="bot-button" type="button" title="Ask the AI">
    <svg viewBox="0 0 120 120" aria-hidden="true">
      <ellipse class="m-ring" cx="60" cy="103" rx="29" ry="6"/>
      <g class="m-body">
        <path class="m-fin" d="M31 33 l5 -19 7 2 -4 20 z"/>
        <path class="m-fin" d="M89 33 l-5 -19 -7 2 4 20 z"/>
        <ellipse class="m-arm" cx="21" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-arm" cx="99" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-shell" cx="60" cy="58" rx="33" ry="31"/>
        <ellipse class="m-visor" cx="60" cy="52" rx="26" ry="19"/>
        <path class="m-eye" d="M47 55 q6 -9 12 0"/>
        <path class="m-eye" d="M61 55 q6 -9 12 0"/>
        <path class="m-chin" d="M46 76 q14 16 28 0 z"/>
      </g>
    </svg>
  </button>
</div>
<script src="/static/hunt.js"></script>
<script src="/static/bubble.js"></script>
<script src="/static/demo.js"></script>"""


# Live logs page: built from the Hunt page so the rail, top bar, chat bubble and Demo stay the same.
_hunt_top, _hunt_rest = HUNT_PAGE.split('  <div class="alertwrap">', 1)
_hunt_bot = _hunt_rest[_hunt_rest.index('<div class="bot" id="bot">'):]
LOGS_PAGE = (_hunt_top
    .replace('class="on" href="/hunt"', 'class="" href="/hunt"')
    .replace('class="" href="/logs"', 'class="on" href="/logs"')
    .replace('<span class="chip">Account: <b>svc_console (read-only)</b></span>',
             '<span class="chip live" id="l-live">Live - every 15 s</span>')
    .replace('<span class="chip">Can read: <b>sysmon, wineventlog, suricata, _internal</b></span>',
             '<span class="chip">Sources: <b>sysmon + wineventlog + suricata</b></span>')
    .replace('<span class="chip">Can change: <b>nothing</b></span>',
             '<span class="chip">Account: <b>read-only</b></span>')
    + """  <div class="alertwrap">
    <section class="card">
      <h2>Live logs <span class="note" id="l-note"></span></h2>
      <form id="l-form" class="huntform">
        <label>Event type
          <select id="l-type"><option value="all">Everything</option></select></label>
        <label>Host
          <select id="l-host"><option value="">all hosts</option></select></label>
        <label>User <input type="text" id="l-user" placeholder="labadmin" maxlength="64" autocomplete="off"></label>
        <label>Time
          <select id="l-range">
            <option value="5m">last 5 minutes</option>
            <option value="15m" selected>last 15 minutes</option>
            <option value="1h">last hour</option>
          </select></label>
        <label>Rows
          <select id="l-limit">
            <option value="50" selected>50</option>
            <option value="100">100</option>
          </select></label>
        <button type="submit">Apply</button>
        <button type="button" id="l-pause" class="iconbtn">Pause</button>
        <span class="muted" id="l-state"></span>
      </form>
      <div class="scroll">
        <table class="events logs-table">
          <thead><tr><th>Time</th><th>Host</th><th>What kind</th><th>User</th><th>What happened</th></tr></thead>
          <tbody id="l-body"></tbody>
        </table>
      </div>
      <div class="spl"><span class="k">The search that was sent to Splunk</span>
        <code id="l-spl">waiting for the first answer</code></div>
      <p class="later">Newest first. New rows light up for a moment. The page skips a refresh while the last
        one is still running, and stops asking while the tab is hidden, so it never uses up Splunk's
        3-search limit. Need older events or an IP filter? Use the Hunt page.</p>
    </section>
  </div>

</div>
</div>
""" + _hunt_bot.replace('/static/hunt.js', '/static/logs.js'))


# Detection health page: built from the Hunt page like Live logs, so the rail, top bar and chat stay the same.
DETECTIONS_PAGE = (_hunt_top
    .replace('class="on" href="/hunt"', 'class="" href="/hunt"')
    .replace('class="" href="/detections"', 'class="on" href="/detections"')
    .replace('<span class="chip">Account: <b>svc_console (read-only)</b></span>',
             '<span class="chip">Source: <b>Splunk run log + triage app</b></span>')
    .replace('<span class="chip">Can read: <b>sysmon, wineventlog, suricata, _internal</b></span>',
             '<span class="chip">Window: <b>last 24 hours</b></span>')
    .replace('<span class="chip">Can change: <b>nothing</b></span>',
             '<span class="chip">Refresh: <b>every 2 minutes</b></span>')
    + """  <div class="alertwrap">
    <section class="card">
      <h2>Detection health <span class="note" id="d-note"></span></h2>
      <div class="d-tiles" id="d-tiles"></div>
      <div class="scroll">
        <table class="events det-table">
          <thead><tr><th>Alarm</th><th>State</th><th>Why</th><th>Last run</th>
            <th title="runs / cards sent / held back by the pause, last 24 hours">Runs / fired / held back</th>
            <th>Last card</th></tr></thead>
          <tbody id="d-body"></tbody>
        </table>
      </div>
      <p class="later">Is every alarm still working? <b>Silent</b> = no run for longer than 20 minutes or 2.5 times
        its own usual gap, or its last run failed. <b>No host</b> = its last card had no host (a sign its search is
        wrong). <b>Retired</b> = switched off on purpose. One fixed search of Splunk's run log, shared with the
        status bar's Detections light, at most once every 2 minutes.</p>
    </section>
  </div>

</div>
</div>
""" + _hunt_bot.replace('/static/hunt.js', '/static/health.js'))

CASES_PAGE = """<div class="shell">
<nav class="rail">
  <div class="logo">S</div>
  <a class="" href="/" title="Overview"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg></a>
  <a class="" href="/alerts" title="Alerts"><svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19L12 3z"/><line x1="12" y1="9.5" x2="12" y2="14"/><circle cx="12" cy="17" r=".6"/></svg></a>
  <a class="on" href="/cases" title="Cases"><svg viewBox="0 0 24 24"><path d="M3 7h6l2 2h10v10H3z"/></svg></a>
  <a class="" href="/ip-lookup" title="IP lookup"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z"/></svg></a>
  <a class="" href="/hosts" title="Hosts"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".7"/><circle cx="7" cy="17" r=".7"/></svg></a>
  <a class="" href="/hunt" title="Hunt"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg></a>
  <a class="" href="/logs" title="Live logs"><svg viewBox="0 0 24 24"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="14" y2="18"/><circle cx="19" cy="18" r="1.2"/></svg></a>
  <a class="" href="/detections" title="Detection health"><svg viewBox="0 0 24 24"><path d="M3 12h4l2-5 4 10 2-5h6"/></svg></a>
  <a class="" href="/mitre" title="MITRE ATT&amp;CK coverage"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><circle cx="12" cy="12" r=".9"/></svg></a>
  <a class="" href="#" data-open-demo title="Demo - launch a simulated attack (Admin only)"><svg viewBox="0 0 24 24"><path d="M7 4.5v15l12-7.5z"/></svg></a>
  <div class="spacer"></div>
  <a class="" href="#" data-open-chat title="Ask the AI (opens the chat)"><svg viewBox="0 0 24 24"><path d="M12 3l2.1 5.4L19.5 10l-5.4 2.1L12 17.5l-2.1-5.4L4.5 10l5.4-1.6z"/></svg></a>
</nav>
<div>
  <div class="topbar">
    <span class="chip">Source: <b>DFIR-IRIS</b></span>
    <span class="chip">Certificate: <b>verified, not skipped</b></span>
    <span class="chip">This page: <b>read-only</b></span>
    <span class="grow"></span>
    <form class="searchbox" method="get" action="/hunt" title="Search the logs - opens the Hunt page">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#7e9a96" stroke-width="2">
        <circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg>
      <input type="text" name="keyword" placeholder="Search the logs (e.g. powershell)" maxlength="80"
             autocomplete="off" aria-label="Search the logs">
    </form>
    <span id="overall">checking...</span>
    <span id="checked-at"></span>
    <button class="iconbtn" id="check-now" type="button">Check now</button>
    <div class="usermenu">
      <button class="avatar" type="button" id="user-btn" aria-haspopup="true" aria-expanded="false"
              title="Menu">S</button>
      <div class="usermenu-list" id="user-menu" hidden>
        <div class="um-head">Signed in as <b>sabbir</b></div>
        <a href="/admin">Admin panel<span>asks for your password</span></a>
        <form method="post" action="/logout"><button type="submit">Log out</button></form>
      </div>
    </div>
  </div>
  <ul id="checks"></ul>
  <div class="alertwrap">
    <div id="c-problem" class="problems" style="display:none"></div>
    <section class="tiles alert-tiles" id="c-tiles"></section>

    <section class="card">
      <h2>Cases in DFIR-IRIS <span class="note" id="c-note"></span></h2>
      <div class="scroll">
        <table class="events hunt-table">
          <thead id="c-head"></thead>
          <tbody id="c-body"></tbody>
        </table>
      </div>
      <p class="later">Cases are opened from Discord: pressing Isolate escalates the IRIS alert into a
        case. This page only reads them - deciding and writing stay in IRIS and in Discord.</p>
    </section>
  </div>

</div>
</div>
<div class="bot" id="bot">
  <section class="bot-panel" id="bot-panel" hidden>
    <header class="bot-head">
      <strong>Ask the AI</strong>
      <span class="muted">llama3.1 on ai-mw &middot; nothing leaves the lab</span>
      <button class="iconbtn" id="bot-new" type="button" title="Forget this chat">New chat</button>
      <button class="iconbtn" id="bot-close" type="button">Close</button>
    </header>
    <div class="bot-log" id="bot-log"></div>
    <form class="bot-form" id="bot-form">
      <input type="text" id="bot-input" placeholder="Is anything wrong right now?" autocomplete="off">
      <button type="submit" id="bot-send">Ask</button>
    </form>
  </section>
  <button class="bot-button" id="bot-button" type="button" title="Ask the AI">
    <svg viewBox="0 0 120 120" aria-hidden="true">
      <ellipse class="m-ring" cx="60" cy="103" rx="29" ry="6"/>
      <g class="m-body">
        <path class="m-fin" d="M31 33 l5 -19 7 2 -4 20 z"/>
        <path class="m-fin" d="M89 33 l-5 -19 -7 2 4 20 z"/>
        <ellipse class="m-arm" cx="21" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-arm" cx="99" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-shell" cx="60" cy="58" rx="33" ry="31"/>
        <ellipse class="m-visor" cx="60" cy="52" rx="26" ry="19"/>
        <path class="m-eye" d="M47 55 q6 -9 12 0"/>
        <path class="m-eye" d="M61 55 q6 -9 12 0"/>
        <path class="m-chin" d="M46 76 q14 16 28 0 z"/>
      </g>
    </svg>
  </button>
</div>
<script src="/static/cases.js"></script>
<script src="/static/bubble.js"></script>
<script src="/static/demo.js"></script>"""

HOSTS_PAGE = """<div class="shell">
<nav class="rail">
  <div class="logo">S</div>
  <a class="" href="/" title="Overview"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg></a>
  <a class="" href="/alerts" title="Alerts"><svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19L12 3z"/><line x1="12" y1="9.5" x2="12" y2="14"/><circle cx="12" cy="17" r=".6"/></svg></a>
  <a class="" href="/cases" title="Cases"><svg viewBox="0 0 24 24"><path d="M3 7h6l2 2h10v10H3z"/></svg></a>
  <a class="" href="/ip-lookup" title="IP lookup"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z"/></svg></a>
  <a class="on" href="/hosts" title="Hosts"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".7"/><circle cx="7" cy="17" r=".7"/></svg></a>
  <a class="" href="/hunt" title="Hunt"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg></a>
  <a class="" href="/logs" title="Live logs"><svg viewBox="0 0 24 24"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="14" y2="18"/><circle cx="19" cy="18" r="1.2"/></svg></a>
  <a class="" href="/detections" title="Detection health"><svg viewBox="0 0 24 24"><path d="M3 12h4l2-5 4 10 2-5h6"/></svg></a>
  <a class="" href="/mitre" title="MITRE ATT&amp;CK coverage"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><circle cx="12" cy="12" r=".9"/></svg></a>
  <a class="" href="#" data-open-demo title="Demo - launch a simulated attack (Admin only)"><svg viewBox="0 0 24 24"><path d="M7 4.5v15l12-7.5z"/></svg></a>
  <div class="spacer"></div>
  <a class="" href="#" data-open-chat title="Ask the AI (opens the chat)"><svg viewBox="0 0 24 24"><path d="M12 3l2.1 5.4L19.5 10l-5.4 2.1L12 17.5l-2.1-5.4L4.5 10l5.4-1.6z"/></svg></a>
</nav>
<div>
  <div class="topbar">
    <span class="chip">Machines: <b>from lab.json</b></span>
    <span class="chip">Network cards: <b>checked live</b></span>
    <span class="chip">This page: <b>read-only</b></span>
    <span class="grow"></span>
    <form class="searchbox" method="get" action="/hunt" title="Search the logs - opens the Hunt page">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#7e9a96" stroke-width="2">
        <circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg>
      <input type="text" name="keyword" placeholder="Search the logs (e.g. powershell)" maxlength="80"
             autocomplete="off" aria-label="Search the logs">
    </form>
    <span id="overall">checking...</span>
    <span id="checked-at"></span>
    <button class="iconbtn" id="check-now" type="button">Check now</button>
    <div class="usermenu">
      <button class="avatar" type="button" id="user-btn" aria-haspopup="true" aria-expanded="false"
              title="Menu">S</button>
      <div class="usermenu-list" id="user-menu" hidden>
        <div class="um-head">Signed in as <b>sabbir</b></div>
        <a href="/admin">Admin panel<span>asks for your password</span></a>
        <form method="post" action="/logout"><button type="submit">Log out</button></form>
      </div>
    </div>
  </div>
  <ul id="checks"></ul>
  <div class="alertwrap">
    <div id="h-problem" class="problems" style="display:none"></div>
    <section class="tiles alert-tiles" id="h-tiles"></section>

    <section class="card">
      <h2>Lab machines <span class="note" id="h-note"></span></h2>
      <div class="scroll">
        <table class="events hosts-table">
          <thead><tr><th>Machine</th><th>IP address</th><th>Answers</th><th>Network card</th>
            <th>Checks</th><th>Isolation</th><th>Logs</th><th>Last alert</th></tr></thead>
          <tbody id="h-body"></tbody>
        </table>
      </div>
      <p class="later">Click a machine for its full card. Names and IPs come from lab.json - change them
        there. The network card column compares the card that really answers with the one saved in
        lab.json: a different one means something else is using that address.</p>
    </section>
  </div>

</div>
</div>
<div class="bot" id="bot">
  <section class="bot-panel" id="bot-panel" hidden>
    <header class="bot-head">
      <strong>Ask the AI</strong>
      <span class="muted">llama3.1 on ai-mw &middot; nothing leaves the lab</span>
      <button class="iconbtn" id="bot-new" type="button" title="Forget this chat">New chat</button>
      <button class="iconbtn" id="bot-close" type="button">Close</button>
    </header>
    <div class="bot-log" id="bot-log"></div>
    <form class="bot-form" id="bot-form">
      <input type="text" id="bot-input" placeholder="Is anything wrong right now?" autocomplete="off">
      <button type="submit" id="bot-send">Ask</button>
    </form>
  </section>
  <button class="bot-button" id="bot-button" type="button" title="Ask the AI">
    <svg viewBox="0 0 120 120" aria-hidden="true">
      <ellipse class="m-ring" cx="60" cy="103" rx="29" ry="6"/>
      <g class="m-body">
        <path class="m-fin" d="M31 33 l5 -19 7 2 -4 20 z"/>
        <path class="m-fin" d="M89 33 l-5 -19 -7 2 4 20 z"/>
        <ellipse class="m-arm" cx="21" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-arm" cx="99" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-shell" cx="60" cy="58" rx="33" ry="31"/>
        <ellipse class="m-visor" cx="60" cy="52" rx="26" ry="19"/>
        <path class="m-eye" d="M47 55 q6 -9 12 0"/>
        <path class="m-eye" d="M61 55 q6 -9 12 0"/>
        <path class="m-chin" d="M46 76 q14 16 28 0 z"/>
      </g>
    </svg>
  </button>
</div>
<script src="/static/machinecard.js"></script>
<script src="/static/hosts.js"></script>
<script src="/static/bubble.js"></script>
<script src="/static/demo.js"></script>"""

MITRE_PAGE = """<div class="shell">
<nav class="rail">
  <div class="logo">S</div>
  <a class="" href="/" title="Overview"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg></a>
  <a class="" href="/alerts" title="Alerts"><svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19L12 3z"/><line x1="12" y1="9.5" x2="12" y2="14"/><circle cx="12" cy="17" r=".6"/></svg></a>
  <a class="" href="/cases" title="Cases"><svg viewBox="0 0 24 24"><path d="M3 7h6l2 2h10v10H3z"/></svg></a>
  <a class="" href="/ip-lookup" title="IP lookup"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z"/></svg></a>
  <a class="" href="/hosts" title="Hosts"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".7"/><circle cx="7" cy="17" r=".7"/></svg></a>
  <a class="" href="/hunt" title="Hunt"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg></a>
  <a class="" href="/logs" title="Live logs"><svg viewBox="0 0 24 24"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="14" y2="18"/><circle cx="19" cy="18" r="1.2"/></svg></a>
  <a class="" href="/detections" title="Detection health"><svg viewBox="0 0 24 24"><path d="M3 12h4l2-5 4 10 2-5h6"/></svg></a>
  <a class="on" href="/mitre" title="MITRE ATT&amp;CK coverage"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><circle cx="12" cy="12" r=".9"/></svg></a>
  <a class="" href="#" data-open-demo title="Demo - launch a simulated attack (Admin only)"><svg viewBox="0 0 24 24"><path d="M7 4.5v15l12-7.5z"/></svg></a>
  <div class="spacer"></div>
  <a class="" href="#" data-open-chat title="Ask the AI (opens the chat)"><svg viewBox="0 0 24 24"><path d="M12 3l2.1 5.4L19.5 10l-5.4 2.1L12 17.5l-2.1-5.4L4.5 10l5.4-1.6z"/></svg></a>
</nav>
<div>
  <div class="topbar">
    <span class="chip">Framework: <b>MITRE ATT&amp;CK Enterprise</b></span>
    <span class="chip">Source: <b>tests/attack-navigator-layer.json</b></span>
    <span class="chip">This page: <b>read-only</b></span>
    <span class="grow"></span>
    <form class="searchbox" method="get" action="/hunt" title="Search the logs - opens the Hunt page">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#7e9a96" stroke-width="2">
        <circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg>
      <input type="text" name="keyword" placeholder="Search the logs (e.g. powershell)" maxlength="80"
             autocomplete="off" aria-label="Search the logs">
    </form>
    <span id="overall">checking...</span>
    <span id="checked-at"></span>
    <button class="iconbtn" id="check-now" type="button">Check now</button>
    <div class="usermenu">
      <button class="avatar" type="button" id="user-btn" aria-haspopup="true" aria-expanded="false"
              title="Menu">S</button>
      <div class="usermenu-list" id="user-menu" hidden>
        <div class="um-head">Signed in as <b>sabbir</b></div>
        <a href="/admin">Admin panel<span>asks for your password</span></a>
        <form method="post" action="/logout"><button type="submit">Log out</button></form>
      </div>
    </div>
  </div>
  <ul id="checks"></ul>
  <div class="alertwrap">
    <div id="mx-problem" class="problems" style="display:none"></div>
    <section class="tiles alert-tiles" id="mx-tiles"></section>
    <section class="card">
      <h2>Detection coverage <span class="note" id="mx-note"></span></h2>
      <div class="mx-wrap"><div class="mx-matrix" id="mx-matrix"></div></div>
      <p class="later">Columns are the attacker's goals (tactics), left to right in the order of an attack.
        Each box is one technique. Click a box to see how it was tested and which alarm caught it.
        Grey columns are goals the lab has not tested at all yet.</p>
    </section>
    <section class="card" id="mx-live">
      <h2>Live: last 7 days <span class="note" id="mx-live-note">checking the alarms and Sysmon...</span></h2>
      <p class="later">Automatic, refreshed every 2 minutes. On the boxes: <b>&#128276;</b> = alarms whose AI report
        named the technique, <b>&#128065;</b> = Sysmon events tagged with it. This is activity, not proof: the
        colours above only change after a test. Techniques that appear here but are <b>not on the map</b> are
        listed below - possible blind spots to test.</p>
      <div id="mx-new"></div>
    </section>
    <section class="card mx-detail mx-hint" id="mx-detail">Click a technique to see its details.</section>
  </div>

</div>
</div>
<div class="bot" id="bot">
  <section class="bot-panel" id="bot-panel" hidden>
    <header class="bot-head">
      <strong>Ask the AI</strong>
      <span class="muted">llama3.1 on ai-mw &middot; nothing leaves the lab</span>
      <button class="iconbtn" id="bot-new" type="button" title="Forget this chat">New chat</button>
      <button class="iconbtn" id="bot-close" type="button">Close</button>
    </header>
    <div class="bot-log" id="bot-log"></div>
    <form class="bot-form" id="bot-form">
      <input type="text" id="bot-input" placeholder="Is anything wrong right now?" autocomplete="off">
      <button type="submit" id="bot-send">Ask</button>
    </form>
  </section>
  <button class="bot-button" id="bot-button" type="button" title="Ask the AI">
    <svg viewBox="0 0 120 120" aria-hidden="true">
      <ellipse class="m-ring" cx="60" cy="103" rx="29" ry="6"/>
      <g class="m-body">
        <path class="m-fin" d="M31 33 l5 -19 7 2 -4 20 z"/>
        <path class="m-fin" d="M89 33 l-5 -19 -7 2 4 20 z"/>
        <ellipse class="m-arm" cx="21" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-arm" cx="99" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-shell" cx="60" cy="58" rx="33" ry="31"/>
        <ellipse class="m-visor" cx="60" cy="52" rx="26" ry="19"/>
        <path class="m-eye" d="M47 55 q6 -9 12 0"/>
        <path class="m-eye" d="M61 55 q6 -9 12 0"/>
        <path class="m-chin" d="M46 76 q14 16 28 0 z"/>
      </g>
    </svg>
  </button>
</div>
<script src="/static/mitre.js"></script>
<script src="/static/bubble.js"></script>
<script src="/static/demo.js"></script>"""

ADMIN_PAGE = """<div class="shell">
<nav class="rail">
  <div class="logo">S</div>
  <a class="" href="/" title="Overview"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg></a>
  <a class="" href="/alerts" title="Alerts"><svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19L12 3z"/><line x1="12" y1="9.5" x2="12" y2="14"/><circle cx="12" cy="17" r=".6"/></svg></a>
  <a class="" href="/cases" title="Cases"><svg viewBox="0 0 24 24"><path d="M3 7h6l2 2h10v10H3z"/></svg></a>
  <a class="" href="/ip-lookup" title="IP lookup"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z"/></svg></a>
  <a class="" href="/hosts" title="Hosts"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".7"/><circle cx="7" cy="17" r=".7"/></svg></a>
  <a class="" href="/hunt" title="Hunt"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg></a>
  <a class="" href="/logs" title="Live logs"><svg viewBox="0 0 24 24"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="14" y2="18"/><circle cx="19" cy="18" r="1.2"/></svg></a>
  <a class="" href="/detections" title="Detection health"><svg viewBox="0 0 24 24"><path d="M3 12h4l2-5 4 10 2-5h6"/></svg></a>
  <a class="" href="/mitre" title="MITRE ATT&amp;CK coverage"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><circle cx="12" cy="12" r=".9"/></svg></a>
  <a class="" href="#" data-open-demo title="Demo - launch a simulated attack (Admin only)"><svg viewBox="0 0 24 24"><path d="M7 4.5v15l12-7.5z"/></svg></a>
  <div class="spacer"></div>
  <a class="" href="#" data-open-chat title="Ask the AI (opens the chat)"><svg viewBox="0 0 24 24"><path d="M12 3l2.1 5.4L19.5 10l-5.4 2.1L12 17.5l-2.1-5.4L4.5 10l5.4-1.6z"/></svg></a>
</nav>
<div>
  <div class="topbar">
    <span class="chip">Admin: <b>login and security</b></span>
    <span class="chip">Secrets: <b>never shown</b></span>
    <span class="grow"></span>
    <form class="searchbox" method="get" action="/hunt" title="Search the logs - opens the Hunt page">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#7e9a96" stroke-width="2">
        <circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg>
      <input type="text" name="keyword" placeholder="Search the logs (e.g. powershell)" maxlength="80"
             autocomplete="off" aria-label="Search the logs">
    </form>
    <span id="overall">checking...</span>
    <span id="checked-at"></span>
    <button class="iconbtn" id="check-now" type="button">Check now</button>
    <div class="usermenu">
      <button class="avatar" type="button" id="user-btn" aria-haspopup="true" aria-expanded="false"
              title="Menu">S</button>
      <div class="usermenu-list" id="user-menu" hidden>
        <div class="um-head">Signed in as <b>sabbir</b></div>
        <a href="/admin">Admin panel<span>asks for your password</span></a>
        <form method="post" action="/logout"><button type="submit">Log out</button></form>
      </div>
    </div>
  </div>
  <ul id="checks"></ul>
  <div class="alertwrap">
    <div id="ad-problem" class="problems" style="display:none"></div>
    <section class="tiles alert-tiles" id="ad-tiles"></section>

    <div class="admin-grid">
      <section class="card">
        <h2>Your session <button class="iconbtn" id="ad-lock" type="button">Lock the Admin panel now</button></h2>
        <div id="ad-session"></div>
        <button class="iconbtn danger" id="ad-signout" type="button">Sign out every other browser</button>
        <p class="later">Use it if you forgot to log out somewhere. This browser stays logged in.</p>
      </section>

      <section class="card">
        <h2>Change the console password</h2>
        <form id="ad-pass" class="adform" autocomplete="off">
          <label>Current password <input type="password" id="ad-current" required autocomplete="current-password"></label>
          <label>New password (at least 12 characters) <input type="password" id="ad-new" required minlength="12" maxlength="128" autocomplete="new-password"></label>
          <label>New password again <input type="password" id="ad-repeat" required minlength="12" maxlength="128" autocomplete="new-password"></label>
          <button type="submit" id="ad-save">Change password</button>
          <p class="adresult" id="ad-pass-result"></p>
        </form>
        <p class="later">A wrong current password counts as a failed login (5 in a row lock the login for
          5 minutes). After the change every other browser is signed out.</p>
      </section>
    </div>

    <section class="card">
      <h2>Login history <span class="note" id="ad-log-note"></span></h2>
      <div class="scroll">
        <table class="events"><thead><tr><th>Time</th><th>What happened</th><th>From</th><th>Detail</th></tr></thead>
          <tbody id="ad-log"></tbody></table>
      </div>
    </section>

    <div class="admin-grid">
      <section class="card">
        <h2>Secrets and certificates <span class="note">values are never shown</span></h2>
        <div id="ad-secrets"></div>
      </section>
      <section class="card">
        <h2>Console</h2>
        <div id="ad-console"></div>
        <button class="iconbtn" id="ad-forget" type="button">Make the assistant forget all chats</button>
      </section>
    </div>
  </div>

</div>
</div>
<div class="bot" id="bot">
  <section class="bot-panel" id="bot-panel" hidden>
    <header class="bot-head">
      <strong>Ask the AI</strong>
      <span class="muted">llama3.1 on ai-mw &middot; nothing leaves the lab</span>
      <button class="iconbtn" id="bot-new" type="button" title="Forget this chat">New chat</button>
      <button class="iconbtn" id="bot-close" type="button">Close</button>
    </header>
    <div class="bot-log" id="bot-log"></div>
    <form class="bot-form" id="bot-form">
      <input type="text" id="bot-input" placeholder="Is anything wrong right now?" autocomplete="off">
      <button type="submit" id="bot-send">Ask</button>
    </form>
  </section>
  <button class="bot-button" id="bot-button" type="button" title="Ask the AI">
    <svg viewBox="0 0 120 120" aria-hidden="true">
      <ellipse class="m-ring" cx="60" cy="103" rx="29" ry="6"/>
      <g class="m-body">
        <path class="m-fin" d="M31 33 l5 -19 7 2 -4 20 z"/>
        <path class="m-fin" d="M89 33 l-5 -19 -7 2 4 20 z"/>
        <ellipse class="m-arm" cx="21" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-arm" cx="99" cy="68" rx="10" ry="6.5"/>
        <ellipse class="m-shell" cx="60" cy="58" rx="33" ry="31"/>
        <ellipse class="m-visor" cx="60" cy="52" rx="26" ry="19"/>
        <path class="m-eye" d="M47 55 q6 -9 12 0"/>
        <path class="m-eye" d="M61 55 q6 -9 12 0"/>
        <path class="m-chin" d="M46 76 q14 16 28 0 z"/>
      </g>
    </svg>
  </button>
</div>
<script src="/static/admin.js"></script>
<script src="/static/bubble.js"></script>
<script src="/static/demo.js"></script>"""


@app.get("/login")
def login_form(error: str = ""):
    messages = {"wrong": "Wrong password.",
                "locked": "Too many wrong passwords - login is locked for 5 minutes."}
    msg = messages.get(error, "")          # only fixed texts, never what the visitor typed
    return page("SOC Console - login", f"""<div class="box"><h1>SOC Console</h1>
<p class="err">{msg}</p>
<form method="post" action="/login">
  <label>Password<br><input type="password" name="password" autofocus required></label><br>
  <button type="submit">Log in</button>
</form></div>""")


@app.post("/login")
def login(request: Request, password: str = Form(...)):
    now = time.time()
    who = request.client.host if request.client else "unknown"
    if now < _fails["locked_until"]:
        log.warning("LOGIN BLOCKED (locked) from %s", who)
        admin.record("blocked", who, "login is locked")
        return RedirectResponse("/login?error=locked", status_code=303)
    if password_ok(password):
        _fails["count"] = 0
        request.session.clear()            # start a fresh session
        request.session["user"] = "sabbir"
        request.session["ep"] = admin.epoch()
        request.session["at"] = int(now)
        request.session["ip"] = who
        log.info("LOGIN OK from %s", who)
        admin.record("ok", who)
        return RedirectResponse("/", status_code=303)
    _fails["count"] += 1
    log.warning("LOGIN FAILED from %s (%d in a row)", who, _fails["count"])
    admin.record("failed", who, f"{_fails['count']} in a row")
    if _fails["count"] >= MAX_FAILS:
        _fails["count"] = 0
        _fails["locked_until"] = now + LOCK_SECONDS
        log.warning("LOGIN LOCKED for %d s after %d failures", LOCK_SECONDS, MAX_FAILS)
        admin.record("locked", who, f"{LOCK_SECONDS // 60} min after {MAX_FAILS} wrong passwords")
        return RedirectResponse("/login?error=locked", status_code=303)
    return RedirectResponse("/login?error=wrong", status_code=303)


@app.post("/logout")
def logout(request: Request):
    if "chat" in request.session:
        forget_chat(request.session["chat"])    # logging out also forgets the assistant chat
    if logged_in(request):
        admin.record("logout", request.client.host if request.client else "unknown")
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@app.get("/")
def home(request: Request):
    if not logged_in(request):
        return RedirectResponse("/login", status_code=303)
    return page("SOC Console - Overview", OVERVIEW_PAGE, with_status=True)


@app.get("/alerts")
def alerts_page(request: Request):
    if not logged_in(request):
        return RedirectResponse("/login", status_code=303)
    return page("SOC Console - Alerts", ALERTS_PAGE, with_status=True)


@app.post("/api/ask")
def api_ask(request: Request, question: str = Form(...)):
    """The floating assistant. It can only read and explain - it changes nothing."""
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return ask_ai(question, chat_id(request))


def chat_id(request: Request) -> str:
    """Each login gets its own chat id, kept in the signed session cookie. The chat itself stays on
    ai-mw; the cookie only carries this random label."""
    if "chat" not in request.session:
        request.session["chat"] = new_chat_id()
    return request.session["chat"]


# ---------------------------------------------------------------- Phase 7: chat from Discord
# The Discord bot on case-bot asks here. It has no login: instead it must (1) come from case-bot's IP,
# (2) carry the long random BOT_ASK_TOKEN from .env, compared in constant time. No token in .env
# = this door is closed. Like everything in the console it is read-only: chat can never isolate.
BOT_ASK_TOKEN = os.environ.get("BOT_ASK_TOKEN", "")


def bot_allowed(request: Request) -> bool:
    if len(BOT_ASK_TOKEN) < 32:
        return False
    if not request.client or request.client.host != lab.ip("case-bot"):
        return False
    given = request.headers.get("authorization", "")
    return hmac.compare_digest(given.encode(), f"Bearer {BOT_ASK_TOKEN}".encode())


async def bot_body(request: Request):
    try:
        body = await request.json()
        user = str(body.get("user", ""))
        return (str(body.get("question", "")), user) if user.isdigit() else (None, None)
    except ValueError:
        return None, None


@app.post("/api/bot/ask")
async def api_bot_ask(request: Request):
    if not bot_allowed(request):
        log.warning("BOT ASK REFUSED from %s", request.client.host if request.client else "?")
        return JSONResponse({"error": "not allowed"}, status_code=403)
    question, user = await bot_body(request)
    if question is None:
        return JSONResponse({"error": "bad request"}, status_code=400)
    # the slow parts (Splunk, the AI) run in a worker thread, so the console stays responsive
    from starlette.concurrency import run_in_threadpool
    extra = await run_in_threadpool(chat_lookup, question[:600])
    return await run_in_threadpool(ask_ai, question, f"discord-{user}", extra, True)


@app.post("/api/bot/new")
async def api_bot_new(request: Request):
    if not bot_allowed(request):
        return JSONResponse({"error": "not allowed"}, status_code=403)
    _, user = await bot_body(request)
    if user is None:
        return JSONResponse({"error": "bad request"}, status_code=400)
    forget_chat(f"discord-{user}")
    return {"ok": True}


@app.get("/api/ask/history")
def api_ask_history(request: Request):
    """The chat so far, so it is still there after you change page."""
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return chat_history(chat_id(request))


@app.post("/api/ask/new")
def api_ask_new(request: Request):
    """'New chat': forget this chat and start a fresh one."""
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    forget_chat(chat_id(request))
    request.session["chat"] = new_chat_id()
    return {"ok": True}


@app.get("/cases")
def cases_page(request: Request):
    if not logged_in(request):
        return RedirectResponse("/login", status_code=303)
    return page("SOC Console - Cases", CASES_PAGE, with_status=True)


@app.get("/api/cases")
def api_cases(request: Request, refresh: bool = False):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return get_cases(force=refresh)


@app.get("/hunt")
def hunt_page(request: Request):
    if not logged_in(request):
        return RedirectResponse("/login", status_code=303)
    return page("SOC Console - Hunt", HUNT_PAGE, with_status=True)


@app.post("/api/hunt")
def api_hunt(request: Request, index: str = Form("both"), range: str = Form("24h"),
             host: str = Form(""), ip: str = Form(""), code: str = Form(""), keyword: str = Form(""),
             limit: str = Form("100"), around: str = Form("")):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return run_hunt({"index": index, "range": range, "host": host, "ip": ip,
                     "code": code, "keyword": keyword, "limit": limit, "around": around})


@app.get("/logs")
def logs_page(request: Request):
    if not logged_in(request):
        return RedirectResponse("/login", status_code=303)
    return page("SOC Console - Live logs", LOGS_PAGE, with_status=True)


@app.get("/api/logs/choices")
def api_logs_choices(request: Request):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return live_logs.choices()


@app.post("/api/logs")
def api_logs(request: Request, type: str = Form("all"), host: str = Form(""), user: str = Form(""),
             range: str = Form("15m"), limit: str = Form("50")):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return live_logs.run({"type": type, "host": host, "user": user, "range": range, "limit": limit})


@app.get("/detections")
def detections_page(request: Request):
    if not logged_in(request):
        return RedirectResponse("/login", status_code=303)
    return page("SOC Console - Detection health", DETECTIONS_PAGE, with_status=True)


@app.get("/api/detections")
def api_detections(request: Request, refresh: bool = False):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return detection_health.get_health(force=refresh)


@app.get("/ip-lookup")
def ip_page(request: Request):
    if not logged_in(request):
        return RedirectResponse("/login", status_code=303)
    return page("SOC Console - IP lookup", IP_PAGE, with_status=True)


@app.post("/api/ip")
def api_ip(request: Request, address: str = Form(...)):
    """POST, not GET: the address stays out of the browser's history and out of link previews."""
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return lookup(address)


@app.get("/api/ip/recent")
def api_ip_recent(request: Request):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return recent_lookups()


@app.get("/hosts")
def hosts_page(request: Request):
    if not logged_in(request):
        return RedirectResponse("/login", status_code=303)
    return page("SOC Console - Hosts", HOSTS_PAGE, with_status=True)


@app.get("/mitre")
def mitre_page(request: Request):
    if not logged_in(request):
        return RedirectResponse("/login", status_code=303)
    return page("SOC Console - MITRE ATT&CK", MITRE_PAGE, with_status=True)


@app.get("/api/mitre/live")
def api_mitre_live(request: Request, refresh: bool = False):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return mitre.live(force=refresh)


@app.get("/api/mitre")
def api_mitre(request: Request):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return mitre.load()


@app.get("/api/hosts")
def api_hosts(request: Request, refresh: bool = False):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return all_hosts(force=refresh)


ADMIN_IDLE_SECONDS = 30 * 60      # the Admin panel locks itself after 30 minutes without use


def admin_unlocked(request: Request, touch: bool = False) -> bool:
    """Re-authentication: even when logged in, the Admin panel needs the password again.
    It stays open while it is used; 30 minutes without an Admin action locks it again.
    touch=True (opening the page, or an Admin action) restarts the 30 minutes. The page's own
    30-second refresh does NOT count as use."""
    if not logged_in(request):
        return False
    until = request.session.get("admin_until", 0)
    if time.time() >= until:
        request.session.pop("admin_until", None)
        return False
    if touch:
        request.session["admin_until"] = int(time.time()) + ADMIN_IDLE_SECONDS
    return True


ADMIN_UNLOCK = """<div class="box"><h1>Admin panel</h1>
<p class="sub-note">Type your console password again. The Admin panel locks itself after 30 minutes
without use.</p>
<p class="err">{msg}</p>
<form method="post" action="/admin/unlock">
  <label>Password<br><input type="password" name="password" autofocus required autocomplete="current-password"></label><br>
  <button type="submit">Open the Admin panel</button>
</form>
<p class="back"><a href="/">Back to the console</a></p></div>"""


@app.get("/admin")
def admin_page(request: Request, error: str = ""):
    if not logged_in(request):
        return RedirectResponse("/login", status_code=303)
    if not admin_unlocked(request, touch=True):
        messages = {"wrong": "Wrong password.",
                    "locked": "Too many wrong passwords - locked for 5 minutes.",
                    "expired": "The Admin panel locked itself after 30 minutes without use."}
        return page("SOC Console - Admin", ADMIN_UNLOCK.format(msg=messages.get(error, "")))
    return page("SOC Console - Admin", ADMIN_PAGE, with_status=True)


@app.post("/admin/unlock")
def admin_unlock(request: Request, password: str = Form(...)):
    if not logged_in(request):
        return RedirectResponse("/login", status_code=303)
    now = time.time()
    who = request.client.host if request.client else "unknown"
    if now < _fails["locked_until"]:
        admin.record("blocked", who, "Admin unlock while locked")
        return RedirectResponse("/admin?error=locked", status_code=303)
    if password_ok(password):
        _fails["count"] = 0
        request.session["admin_until"] = int(now) + ADMIN_IDLE_SECONDS
        admin.record("admin opened", who, "30 min without use locks it")
        return RedirectResponse("/admin", status_code=303)
    _fails["count"] += 1            # a wrong password here counts like a wrong login
    log.warning("ADMIN UNLOCK FAILED from %s (%d in a row)", who, _fails["count"])
    admin.record("wrong password (Admin)", who, f"{_fails['count']} in a row")
    if _fails["count"] >= MAX_FAILS:
        _fails["count"] = 0
        _fails["locked_until"] = now + LOCK_SECONDS
        admin.record("locked", who, f"{LOCK_SECONDS // 60} min after {MAX_FAILS} wrong passwords")
        return RedirectResponse("/admin?error=locked", status_code=303)
    return RedirectResponse("/admin?error=wrong", status_code=303)


def admin_refused(request: Request):
    """Answer for /api/admin* when the panel is not open (or no longer)."""
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return JSONResponse({"error": "admin locked"}, status_code=403)


@app.get("/api/admin")
def api_admin(request: Request):
    if not admin_unlocked(request):
        return admin_refused(request)
    info = admin.health(HERE / ".env", ask_module.chats_active(), len(BOT_ASK_TOKEN) >= 32,
                        lab.ip("case-bot"), SPLUNK_FINGERPRINT, len(lab.LAB["machines"]))
    at = request.session.get("at")
    info["session"] = {"since": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(at)) if at else "?",
                       "until": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(at + 8 * 3600)) if at else "?",
                       "from": request.session.get("ip", "?"),
                       "now_from": request.client.host if request.client else "?"}
    info["admin_until"] = time.strftime("%H:%M", time.localtime(request.session.get("admin_until", 0)))
    info["lock"] = {"wrong_in_a_row": _fails["count"],
                    "locked_for": max(0, int(_fails["locked_until"] - time.time()))}
    return info


@app.post("/api/admin/password")
def api_admin_password(request: Request, current: str = Form(...), new: str = Form(...), repeat: str = Form(...)):
    """Needs the CURRENT password again: a stolen, still-open browser cannot change it."""
    if not admin_unlocked(request, touch=True):
        return admin_refused(request)
    who = request.client.host if request.client else "unknown"
    now = time.time()
    if now < _fails["locked_until"]:
        return {"ok": False, "message": "Too many wrong passwords - wait 5 minutes."}
    if not password_ok(current):
        _fails["count"] += 1
        admin.record("wrong current password", who, "on the Admin page")
        if _fails["count"] >= MAX_FAILS:
            _fails["count"] = 0
            _fails["locked_until"] = now + LOCK_SECONDS
            admin.record("locked", who, f"{LOCK_SECONDS // 60} min after {MAX_FAILS} wrong passwords")
        return {"ok": False, "message": "The current password is wrong."}
    _fails["count"] = 0
    problem = admin.check_new_password(current, new, repeat)
    if problem:
        return {"ok": False, "message": problem}
    try:
        admin.save_password(new)
    except (RuntimeError, OSError) as error:
        return {"ok": False, "message": f"Not saved: {error}"}
    request.session["ep"] = admin.bump_epoch()          # every OTHER session is now signed out
    admin.record("password changed", who, "other sessions signed out")
    log.warning("CONSOLE PASSWORD CHANGED from %s", who)
    return {"ok": True, "message": "Password changed. Every other browser is now signed out."}


@app.post("/api/admin/signout-others")
def api_admin_signout(request: Request):
    if not admin_unlocked(request, touch=True):
        return admin_refused(request)
    request.session["ep"] = admin.bump_epoch()
    admin.record("signed out everywhere else", request.client.host if request.client else "unknown")
    return {"ok": True}


@app.post("/api/admin/forget-chats")
def api_admin_forget(request: Request):
    if not admin_unlocked(request, touch=True):
        return admin_refused(request)
    return {"ok": True, "forgotten": ask_module.forget_all()}


@app.post("/api/admin/lock")
def api_admin_lock(request: Request):
    """'Lock now': close the Admin panel; the rest of the console stays logged in."""
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    request.session.pop("admin_until", None)
    admin.record("admin locked", request.client.host if request.client else "unknown", "Lock now")
    return {"ok": True}


# ---------------------------------------------------------------- Demo button (Admin only)
# The ONE part of the console that can attack. Every call needs the Admin panel unlocked, the
# target and plan must be on the allow-lists (lab.json "demo" block, demo-plans.json), and every
# action goes into the console history. See demo.py for the full list of fences.
def _who(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@app.get("/api/demo")
def api_demo(request: Request):
    if not admin_unlocked(request):
        return admin_refused(request)
    return demo.overview()


@app.post("/api/demo/agent")
def api_demo_agent(request: Request, target: str = Form(...)):
    if not admin_unlocked(request, touch=True):
        return admin_refused(request)
    answer = demo.start_agent(target)
    admin.record("demo: agent start", _who(request), f"{target[:40]} -> {answer['message'][:80]}")
    log.warning("DEMO agent start on %s by %s: %s", target[:40], _who(request), answer["message"][:80])
    return answer


@app.post("/api/demo/run")
def api_demo_run(request: Request, target: str = Form(...), plan: str = Form(...)):
    if not admin_unlocked(request, touch=True):
        return admin_refused(request)
    answer = demo.run_plan(target, plan)
    admin.record("demo: run plan", _who(request), f"{plan[:30]} on {target[:40]} -> {answer['message'][:80]}")
    log.warning("DEMO run %s on %s by %s: %s", plan[:30], target[:40], _who(request), answer["message"][:80])
    return answer


@app.post("/api/demo/stop")
def api_demo_stop(request: Request):
    """Stop must always be reachable while logged in - even if the Admin panel has just locked
    itself mid-demo. Stopping can only make things safer, so it needs the login, not the unlock."""
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    answer = demo.stop_all()
    admin.record("demo: STOP", _who(request), answer["message"][:120])
    log.warning("DEMO STOP by %s: %s", _who(request), answer["message"][:120])
    return answer


@app.get("/api/lab")
def api_lab(request: Request):
    """The machines from lab.json, for drawing the map. Login needed, like every /api route."""
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return lab.for_browser()


@app.get("/api/machine/{machine_id}")
def api_machine(request: Request, machine_id: str):
    """Live details for one machine (the card on the map). Only ids from lab.json are accepted."""
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    data = machine_details(machine_id)
    if data is None:
        return JSONResponse({"error": "unknown machine"}, status_code=404)
    return data


@app.get("/api/isolation")
def api_isolation(request: Request, refresh: bool = False):
    """What the analyst decided in Discord. Kept apart from /api/alerts on purpose: if case-bot is
    asleep this is the only slow call, and the alert list still loads straight away."""
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return get_decisions(force=refresh)


@app.get("/api/alerts")
def api_alerts(request: Request, refresh: bool = False):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return get_alerts(force=refresh)


@app.get("/api/alerts/{stamp}")
def api_alert(request: Request, stamp: str):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    detail = report_for(stamp)
    if detail is None:
        return JSONResponse({"error": "no such alert"}, status_code=404)
    return detail


@app.get("/api/overview")
def api_overview(request: Request, refresh: bool = False):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return get_overview(force=refresh)


@app.get("/api/status")
def api_status(request: Request, refresh: bool = False):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return get_status(force=refresh)


STATIC_FILES = {"status.js": "application/javascript",
                "overview.js": "application/javascript",
                "machinecard.js": "application/javascript",
                "alerts.js": "application/javascript",
                "iplookup.js": "application/javascript",
                "hunt.js": "application/javascript",
                "logs.js": "application/javascript",
                "health.js": "application/javascript",
                "bubble.js": "application/javascript",
                "cases.js": "application/javascript",
                "hosts.js": "application/javascript",
                "admin.js": "application/javascript",
                "usermenu.js": "application/javascript",
                "demo.js": "application/javascript",
                "mitre.js": "application/javascript",
                "console.css": "text/css"}


@app.get("/static/{name}")
def static_file(name: str):
    """Separate files, not inline: the page's security rule (CSP) blocks inline scripts.
    Only the names in this list are ever served, so no one can ask for another file on the disk."""
    kind = STATIC_FILES.get(name)
    if kind is None:
        return Response("not found", status_code=404)
    return Response((HERE / name).read_text(), media_type=kind)


@app.get("/health")
def health():
    return {"app": "ok"}           # says only "alive" - safe without login
