"""Admin panel (2026-12-10): change the console password, login history, session control, health of
secrets and certificates.

Where things are kept - all in ~/soc-console/data/ (the ONLY folder the service may write; see
soc-console.service ReadWritePaths). .env itself stays read-only for the console:
  data/password.hash   the new password's scrypt hash, once changed here (wins over .env)
  data/session-epoch   a number; every session carries the number it logged in with. Raising it
                       (password change / "sign out everywhere else") makes all other sessions invalid
  data/logins.jsonl    login history, one line per event, only ever appended
Secrets are never shown: only whether a setting exists.
"""
import hashlib
import hmac
import json
import os
import platform
import secrets
import stat
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).parent
DATA = HERE / "data"
PASSWORD_FILE = DATA / "password.hash"
EPOCH_FILE = DATA / "session-epoch"
LOGINS_FILE = DATA / "logins.jsonl"
STARTED = time.time()
MIN_LENGTH, MAX_LENGTH = 12, 128
SETTINGS = ["CONSOLE_PASSWORD_HASH", "CONSOLE_SESSION_SECRET", "SPLUNK_USER", "SPLUNK_PASSWORD",
            "IRIS_API_KEY", "TRIAGE_LOOKUP_TOKEN", "BOT_ASK_TOKEN",
            "CALDERA_API_KEY"]
_lock = threading.Lock()
_memory_log = []            # used only if data/ cannot be written, so nothing is lost silently


# ---------------------------------------------------------------- password
def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"scrypt:{salt.hex()}:{digest.hex()}"


def matches(password, stored):
    try:
        _, salt_hex, digest_hex = stored.split(":")
        digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


def current_hash(env_hash):
    """The password set on the Admin page wins; otherwise the one from .env (make_password.py)."""
    try:
        saved = PASSWORD_FILE.read_text().strip()
        if saved.startswith("scrypt:") and saved.count(":") == 2:
            return saved
    except OSError:
        pass
    return env_hash


def writable():
    return DATA.is_dir() and os.access(DATA, os.W_OK)


def _write_private(path, text):
    """Write a file only the owner can read, replacing it in one step (no half-written file)."""
    temp = path.with_suffix(".tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(temp, path)


def save_password(new_password):
    if not writable():
        raise RuntimeError("the data folder is missing or not writable (see the Admin setup in docs/06)")
    _write_private(PASSWORD_FILE, hash_password(new_password) + "\n")


def check_new_password(current, new, repeat):
    """'' if fine, otherwise the reason in plain words."""
    if new != repeat:
        return "The two new passwords are different."
    if len(new) < MIN_LENGTH:
        return f"The new password must be at least {MIN_LENGTH} characters."
    if len(new) > MAX_LENGTH:
        return f"The new password must be at most {MAX_LENGTH} characters."
    if new == current:
        return "The new password is the same as the current one."
    return ""


# ---------------------------------------------------------------- sessions
def _read_epoch():
    try:
        return int(EPOCH_FILE.read_text().strip())
    except (OSError, ValueError):
        return 0


_epoch = {"value": _read_epoch()}


def epoch():
    return _epoch["value"]


def bump_epoch():
    """Every session that logged in before this moment stops working."""
    with _lock:
        _epoch["value"] += 1
        if writable():
            _write_private(EPOCH_FILE, f"{_epoch['value']}\n")
        return _epoch["value"]


# ---------------------------------------------------------------- login history
def record(event, ip, detail=""):
    line = {"time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "event": event,
            "from": ip, "detail": detail}
    with _lock:
        try:
            if not writable():
                raise OSError("not writable")
            with open(LOGINS_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(line) + "\n")
            os.chmod(LOGINS_FILE, 0o600)
        except OSError:
            _memory_log.append(line)
            del _memory_log[:-200]


def recent(limit=25):
    lines = []
    try:
        with open(LOGINS_FILE, encoding="utf-8") as f:
            lines = f.readlines()[-500:]
    except OSError:
        pass
    events = []
    for raw in lines:
        try:
            events.append(json.loads(raw))
        except ValueError:
            continue
    events += _memory_log
    events.sort(key=lambda e: e.get("time", ""))
    return list(reversed(events[-limit:])), events


# ---------------------------------------------------------------- health
def _cert(path):
    if not path.exists():
        return {"file": path.name, "state": "missing"}
    try:
        out = subprocess.run(["openssl", "x509", "-noout", "-enddate", "-subject", "-in", str(path)],
                             capture_output=True, text=True, timeout=5).stdout
        end = next(l.split("=", 1)[1] for l in out.splitlines() if l.startswith("notAfter="))
        until = datetime.strptime(end.replace("  ", " ").strip(), "%b %d %H:%M:%S %Y %Z")
        days = (until - datetime.utcnow()).days
        subject = next((l.split("=", 1)[1].strip() for l in out.splitlines() if l.startswith("subject=")), "")
        return {"file": path.name, "state": "ok" if days > 30 else ("warn" if days > 0 else "fail"),
                "until": until.strftime("%Y-%m-%d"), "days_left": days, "subject": subject[:80]}
    except (OSError, StopIteration, ValueError, subprocess.SubprocessError):
        return {"file": path.name, "state": "unknown"}


def health(env_file, chats_active, bot_door_open, case_bot_ip, splunk_pin, lab_count):
    try:
        mode = stat.S_IMODE(env_file.stat().st_mode)
        env = {"mode": oct(mode)[2:], "private": mode & 0o077 == 0}
    except OSError:
        env = {"mode": "?", "private": False}
    shown, everything = recent(25)
    day_ago = datetime.fromtimestamp(time.time() - 86400).strftime("%Y-%m-%d %H:%M:%S")
    return {
        "settings": [{"name": n, "set": bool(os.environ.get(n))} for n in SETTINGS],
        "env_file": env,
        "password_source": "Admin page" if PASSWORD_FILE.exists() else ".env (make_password.py)",
        "data_writable": writable(),
        "certificates": [_cert(HERE / "tls" / "console-cert.pem"), _cert(HERE / "tls" / "iris-cert.pem")],
        "splunk_pin": splunk_pin[:8] + "..." + splunk_pin[-8:],
        "bot_door": {"open": bot_door_open, "only_from": case_bot_ip},
        "console": {"running_since": datetime.fromtimestamp(STARTED).strftime("%Y-%m-%d %H:%M:%S"),
                    "python": platform.python_version(), "machines_in_lab_json": lab_count,
                    "assistant_chats": chats_active},
        "logins": shown,
        "failed_24h": sum(1 for e in everything if e.get("event") in ("failed", "locked", "wrong current password")
                          and e.get("time", "") >= day_ago),
    }
