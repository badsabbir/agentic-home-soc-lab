"""SOC Console - step 5: login page.

Nothing is shown without logging in (except /health, which only says the app is alive).
The password is never stored: .env holds only its scrypt hash (made by make_password.py).
"""
import hashlib
import hmac
import logging
import os
import time
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

load_dotenv(Path(__file__).with_name(".env"))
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


STYLE = ("body{background:#111;color:#eee;font-family:sans-serif;padding:40px}"
         "input,button{font-size:16px;padding:8px;margin:4px 0}"
         ".err{color:#ff6b6b}.box{max-width:360px}")


def page(title: str, body: str) -> HTMLResponse:
    return HTMLResponse(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{title}</title><style>{STYLE}</style></head>
<body>{body}</body></html>""")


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
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return page("SOC Console", f"""<h1>SOC Console</h1>
<p>Hello Sabbir - you are logged in.</p>
<p>Server time: {now}</p>
<form method="post" action="/logout"><button type="submit">Log out</button></form>""")


@app.get("/health")
def health():
    return {"app": "ok"}           # says only "alive" - safe without login
