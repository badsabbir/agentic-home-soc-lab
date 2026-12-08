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

from overview import get_overview
from status import get_status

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


OVERVIEW_PAGE = """<div class="shell">
<nav class="rail">
  <div class="logo">S</div>
  <a class="on" href="/" title="Overview"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg></a>
  <a class="soon" href="#" title="Alerts - step 4"><svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19L12 3z"/><line x1="12" y1="9.5" x2="12" y2="14"/><circle cx="12" cy="17" r=".6"/></svg></a>
  <a class="soon" href="#" title="Cases - step 4"><svg viewBox="0 0 24 24"><path d="M3 7h6l2 2h10v10H3z"/></svg></a>
  <a class="soon" href="#" title="IP lookup - step 5"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z"/></svg></a>
  <a class="soon" href="#" title="Hosts"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".7"/><circle cx="7" cy="17" r=".7"/></svg></a>
  <a class="soon" href="#" title="Hunt - step 6"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><line x1="15.5" y1="15.5" x2="21" y2="21"/></svg></a>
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
    <p class="later">Alerts, AI verdicts and IRIS cases fill the empty slots at step 4.
      Until then this page shows only what Splunk can prove.</p>
  </section>
</div>
</div>
<script src="/static/overview.js"></script>"""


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
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@app.get("/")
def home(request: Request):
    if not logged_in(request):
        return RedirectResponse("/login", status_code=303)
    return page("SOC Console - Overview", OVERVIEW_PAGE, with_status=True)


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
