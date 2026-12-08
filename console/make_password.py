"""Ask for the console password and save ONLY its hash (plus a session key) in .env."""
import getpass
import hashlib
import secrets
import sys
from pathlib import Path

ENV = Path(__file__).with_name(".env")

p1 = getpass.getpass("New console password (at least 12 characters): ")
if len(p1) < 12:
    sys.exit("Too short - use at least 12 characters. Nothing saved.")
p2 = getpass.getpass("Same password again: ")
if p1 != p2:
    sys.exit("The two passwords are different. Nothing saved.")

# scrypt: a slow, memory-hungry hash, so guessing passwords from the hash is very expensive.
salt = secrets.token_bytes(16)
digest = hashlib.scrypt(p1.encode(), salt=salt, n=2**14, r=8, p=1)

keep = [line for line in ENV.read_text().splitlines()
        if not line.startswith(("CONSOLE_PASSWORD_HASH=", "CONSOLE_SESSION_SECRET="))]
keep.append(f"CONSOLE_PASSWORD_HASH=scrypt:{salt.hex()}:{digest.hex()}")
keep.append(f"CONSOLE_SESSION_SECRET={secrets.token_urlsafe(32)}")
ENV.write_text("\n".join(keep) + "\n")
print("Saved in .env: the password HASH and a new session key. The password itself is not stored.")
