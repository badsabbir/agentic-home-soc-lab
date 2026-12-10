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
from iplookup import lookup, recent_lookups
from overview import get_overview
from status import get_status
import lab
from machine import all_hosts, details as machine_details
from chatlookup import lookup as chat_lookup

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
    """Hash what was typed the same way, then compare in constant time."""
    _, salt_hex, digest_hex = PASSWORD_HASH.split(":")
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1)
    return hmac.compare_digest(digest.hex(), digest_hex)


def logged_in(request: Request) -> bool:
    return request.session.get("user") == "sabbir"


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
"""

STATUS_BAR = """<script src="/static/status.js"></script>"""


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
  <div class="spacer"></div>
  <a class="soon" href="#" title="Ask the AI - step 7"><svg viewBox="0 0 24 24"><path d="M12 3l2.1 5.4L19.5 10l-5.4 2.1L12 17.5l-2.1-5.4L4.5 10l5.4-1.6z"/></svg></a>
  <a class="soon" href="#" title="Settings"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3.2"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/></svg></a>
</nav>
<div>
  <div class="topbar">
    <span class="chip">Lab: <b>192.168.50.0/24</b></span>
    <span class="chip">Range: <b>Last 24 hours</b></span>
    <span class="chip">Indexes: <b>sysmon + wineventlog</b></span>
    <span class="grow"></span>
    <div class="searchbox">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#7e9a96" stroke-width="2">
        <circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg>
      <input type="text" placeholder="Search - the Hunt page arrives in step 6" disabled>
    </div>
    <span id="overall">checking...</span>
    <span id="checked-at"></span>
    <button class="iconbtn" id="check-now" type="button">Check now</button>
    <form method="post" action="/logout"><button class="iconbtn" type="submit">Log out</button></form>
    <div class="avatar">S</div>
  </div>
  <ul id="checks"></ul>
  <div id="ov-problems" class="problems" style="display:none"></div>

  <div class="board">
    <section class="hero">
      <h1>Security Operations Center</h1>
      <p class="sub">Live lab telemetry &middot; <span id="ov-generated">loading...</span></p>
      <div id="map"></div>
      <div class="floatcard">
        <h3>Event activity, 24 h</h3>
        <div id="spark"></div>
        <div class="row"><span id="spark-from"></span><span id="spark-to"></span></div>
      </div>
      <div class="askbar">
        <span class="tag">Ask the AI</span>
        <span class="q">"Why did win-target trigger that alert?" - arrives in step 7</span>
        <button class="send" type="button" disabled>Send</button>
      </div>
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
<script src="/static/bubble.js"></script>"""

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
  <div class="spacer"></div>
  <a class="soon" href="#" title="Ask the AI - step 7"><svg viewBox="0 0 24 24"><path d="M12 3l2.1 5.4L19.5 10l-5.4 2.1L12 17.5l-2.1-5.4L4.5 10l5.4-1.6z"/></svg></a>
  <a class="soon" href="#" title="Settings"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3.2"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/></svg></a>
</nav>
<div>
  <div class="topbar">
    <span class="chip">Source: <b>triage app (read-only)</b></span>
    <span class="chip">Showing: <b>the 60 newest alerts</b></span>
    <span class="chip">AI: <b>local Ollama</b></span>
    <span class="grow"></span>
    <div class="searchbox">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#7e9a96" stroke-width="2">
        <circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg>
      <input type="text" placeholder="Search - the Hunt page arrives in step 6" disabled>
    </div>
    <span id="overall">checking...</span>
    <span id="checked-at"></span>
    <button class="iconbtn" id="check-now" type="button">Check now</button>
    <form method="post" action="/logout"><button class="iconbtn" type="submit">Log out</button></form>
    <div class="avatar">S</div>
  </div>
  <ul id="checks"></ul>
  <div id="al-problem" class="problems" style="display:none"></div>

  <div class="alertwrap">
    <section class="tiles alert-tiles" id="al-tiles"></section>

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
<script src="/static/bubble.js"></script>"""

IP_PAGE = """<div class="shell">
<nav class="rail">
  <div class="logo">S</div>
  <a class="" href="/" title="Overview"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg></a>
  <a class="" href="/alerts" title="Alerts"><svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19L12 3z"/><line x1="12" y1="9.5" x2="12" y2="14"/><circle cx="12" cy="17" r=".6"/></svg></a>
  <a class="" href="/cases" title="Cases"><svg viewBox="0 0 24 24"><path d="M3 7h6l2 2h10v10H3z"/></svg></a>
  <a class="on" href="/ip-lookup" title="IP lookup"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z"/></svg></a>
  <a class="" href="/hosts" title="Hosts"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".7"/><circle cx="7" cy="17" r=".7"/></svg></a>
  <a class="" href="/hunt" title="Hunt"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg></a>
  <div class="spacer"></div>
  <a class="soon" href="#" title="Ask the AI - step 7"><svg viewBox="0 0 24 24"><path d="M12 3l2.1 5.4L19.5 10l-5.4 2.1L12 17.5l-2.1-5.4L4.5 10l5.4-1.6z"/></svg></a>
  <a class="soon" href="#" title="Settings"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3.2"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/></svg></a>
</nav>
<div>
  <div class="topbar">
    <span class="chip">Asks: <b>AbuseIPDB + VirusTotal</b></span>
    <span class="chip">Through: <b>the triage app</b></span>
    <span class="chip">Answers kept: <b>24 hours</b></span>
    <span class="grow"></span>
    <div class="searchbox">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#7e9a96" stroke-width="2">
        <circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg>
      <input type="text" placeholder="Search - the Hunt page arrives in step 6" disabled>
    </div>
    <span id="overall">checking...</span>
    <span id="checked-at"></span>
    <button class="iconbtn" id="check-now" type="button">Check now</button>
    <form method="post" action="/logout"><button class="iconbtn" type="submit">Log out</button></form>
    <div class="avatar">S</div>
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
<script src="/static/bubble.js"></script>"""

HUNT_PAGE = """<div class="shell">
<nav class="rail">
  <div class="logo">S</div>
  <a class="" href="/" title="Overview"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg></a>
  <a class="" href="/alerts" title="Alerts"><svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19L12 3z"/><line x1="12" y1="9.5" x2="12" y2="14"/><circle cx="12" cy="17" r=".6"/></svg></a>
  <a class="" href="/cases" title="Cases"><svg viewBox="0 0 24 24"><path d="M3 7h6l2 2h10v10H3z"/></svg></a>
  <a class="" href="/ip-lookup" title="IP lookup"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z"/></svg></a>
  <a class="" href="/hosts" title="Hosts"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".7"/><circle cx="7" cy="17" r=".7"/></svg></a>
  <a class="on" href="/hunt" title="Hunt"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg></a>
  <div class="spacer"></div>
  <a class="soon" href="#" title="Ask the AI - step 7"><svg viewBox="0 0 24 24"><path d="M12 3l2.1 5.4L19.5 10l-5.4 2.1L12 17.5l-2.1-5.4L4.5 10l5.4-1.6z"/></svg></a>
  <a class="soon" href="#" title="Settings"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3.2"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/></svg></a>
</nav>
<div>
  <div class="topbar">
    <span class="chip">Account: <b>svc_console (read-only)</b></span>
    <span class="chip">Can read: <b>sysmon, wineventlog, _internal</b></span>
    <span class="chip">Can change: <b>nothing</b></span>
    <span class="grow"></span>
    <div class="searchbox">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#7e9a96" stroke-width="2">
        <circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg>
      <input type="text" placeholder="Search - the Hunt page arrives in step 6" disabled>
    </div>
    <span id="overall">checking...</span>
    <span id="checked-at"></span>
    <button class="iconbtn" id="check-now" type="button">Check now</button>
    <form method="post" action="/logout"><button class="iconbtn" type="submit">Log out</button></form>
    <div class="avatar">S</div>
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
          </select></label>
        <label>Time
          <select id="h-range">
            <option value="15m">last 15 minutes</option>
            <option value="1h">last hour</option>
            <option value="4h">last 4 hours</option>
            <option value="24h" selected>last 24 hours</option>
            <option value="7d">last 7 days</option>
          </select></label>
        <label>Host <input type="text" id="h-host" placeholder="win-target" autocomplete="off"></label>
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
        checked pieces, and the account behind it can only read sysmon, wineventlog and _internal.</p>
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
<script src="/static/bubble.js"></script>"""

CASES_PAGE = """<div class="shell">
<nav class="rail">
  <div class="logo">S</div>
  <a class="" href="/" title="Overview"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg></a>
  <a class="" href="/alerts" title="Alerts"><svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19L12 3z"/><line x1="12" y1="9.5" x2="12" y2="14"/><circle cx="12" cy="17" r=".6"/></svg></a>
  <a class="on" href="/cases" title="Cases"><svg viewBox="0 0 24 24"><path d="M3 7h6l2 2h10v10H3z"/></svg></a>
  <a class="" href="/ip-lookup" title="IP lookup"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z"/></svg></a>
  <a class="" href="/hosts" title="Hosts"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".7"/><circle cx="7" cy="17" r=".7"/></svg></a>
  <a class="" href="/hunt" title="Hunt"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg></a>
  <div class="spacer"></div>
  <a class="soon" href="#" title="Ask the AI - step 7"><svg viewBox="0 0 24 24"><path d="M12 3l2.1 5.4L19.5 10l-5.4 2.1L12 17.5l-2.1-5.4L4.5 10l5.4-1.6z"/></svg></a>
  <a class="soon" href="#" title="Settings"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3.2"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/></svg></a>
</nav>
<div>
  <div class="topbar">
    <span class="chip">Source: <b>DFIR-IRIS</b></span>
    <span class="chip">Certificate: <b>verified, not skipped</b></span>
    <span class="chip">This page: <b>read-only</b></span>
    <span class="grow"></span>
    <div class="searchbox">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#7e9a96" stroke-width="2">
        <circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg>
      <input type="text" placeholder="Search - the Hunt page arrives in step 6" disabled>
    </div>
    <span id="overall">checking...</span>
    <span id="checked-at"></span>
    <button class="iconbtn" id="check-now" type="button">Check now</button>
    <form method="post" action="/logout"><button class="iconbtn" type="submit">Log out</button></form>
    <div class="avatar">S</div>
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
<script src="/static/bubble.js"></script>"""

HOSTS_PAGE = """<div class="shell">
<nav class="rail">
  <div class="logo">S</div>
  <a class="" href="/" title="Overview"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg></a>
  <a class="" href="/alerts" title="Alerts"><svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19L12 3z"/><line x1="12" y1="9.5" x2="12" y2="14"/><circle cx="12" cy="17" r=".6"/></svg></a>
  <a class="" href="/cases" title="Cases"><svg viewBox="0 0 24 24"><path d="M3 7h6l2 2h10v10H3z"/></svg></a>
  <a class="" href="/ip-lookup" title="IP lookup"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z"/></svg></a>
  <a class="on" href="/hosts" title="Hosts"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".7"/><circle cx="7" cy="17" r=".7"/></svg></a>
  <a class="" href="/hunt" title="Hunt"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg></a>
  <div class="spacer"></div>
  <a class="soon" href="#" title="Ask the AI - step 7"><svg viewBox="0 0 24 24"><path d="M12 3l2.1 5.4L19.5 10l-5.4 2.1L12 17.5l-2.1-5.4L4.5 10l5.4-1.6z"/></svg></a>
  <a class="soon" href="#" title="Settings"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3.2"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/></svg></a>
</nav>
<div>
  <div class="topbar">
    <span class="chip">Machines: <b>from lab.json</b></span>
    <span class="chip">Network cards: <b>checked live</b></span>
    <span class="chip">This page: <b>read-only</b></span>
    <span class="grow"></span>
    <div class="searchbox">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#7e9a96" stroke-width="2">
        <circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg>
      <input type="text" placeholder="Search - the Hunt page arrives in step 6" disabled>
    </div>
    <span id="overall">checking...</span>
    <span id="checked-at"></span>
    <button class="iconbtn" id="check-now" type="button">Check now</button>
    <form method="post" action="/logout"><button class="iconbtn" type="submit">Log out</button></form>
    <div class="avatar">S</div>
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
<script src="/static/bubble.js"></script>"""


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
        return RedirectResponse("/login?error=locked", status_code=303)
    if password_ok(password):
        _fails["count"] = 0
        request.session.clear()            # start a fresh session
        request.session["user"] = "sabbir"
        log.info("LOGIN OK from %s", who)
        return RedirectResponse("/", status_code=303)
    _fails["count"] += 1
    log.warning("LOGIN FAILED from %s (%d in a row)", who, _fails["count"])
    if _fails["count"] >= MAX_FAILS:
        _fails["count"] = 0
        _fails["locked_until"] = now + LOCK_SECONDS
        log.warning("LOGIN LOCKED for %d s after %d failures", LOCK_SECONDS, MAX_FAILS)
        return RedirectResponse("/login?error=locked", status_code=303)
    return RedirectResponse("/login?error=wrong", status_code=303)


@app.post("/logout")
def logout(request: Request):
    if "chat" in request.session:
        forget_chat(request.session["chat"])    # logging out also forgets the assistant chat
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
             host: str = Form(""), code: str = Form(""), keyword: str = Form(""),
             limit: str = Form("100")):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return run_hunt({"index": index, "range": range, "host": host,
                     "code": code, "keyword": keyword, "limit": limit})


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


@app.get("/api/hosts")
def api_hosts(request: Request, refresh: bool = False):
    if not logged_in(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return all_hosts(force=refresh)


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
                "bubble.js": "application/javascript",
                "cases.js": "application/javascript",
                "hosts.js": "application/javascript",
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
