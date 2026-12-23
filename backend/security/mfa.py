"""TOTP multi-factor authentication (RFC 6238), stdlib only.

The shared secret is stored Fernet-encrypted in the database and is only
returned once, at setup time, so the user can register it in an authenticator app.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

DIGITS = 6
PERIOD = 30
ISSUER = "KALI AI Agent"


def generate_secret(length: int = 20) -> str:
    return base64.b32encode(secrets.token_bytes(length)).decode("ascii").rstrip("=")


def _hotp(secret: str, counter: int, digits: int = DIGITS) -> str:
    secret = secret.upper().strip()
    padding = "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(secret + padding)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10**digits)).zfill(digits)


def totp(secret: str, at: int | None = None) -> str:
    timestamp = int(at if at is not None else time.time())
    return _hotp(secret, timestamp // PERIOD)


def verify_totp(secret: str, code: str, valid_window: int = 1, at: int | None = None) -> bool:
    """Constant-time verification with ±valid_window periods of clock drift."""
    code = (code or "").strip().replace(" ", "")
    if not secret or not code.isdigit() or len(code) != DIGITS:
        return False
    now = int(at if at is not None else time.time())
    for offset in range(-valid_window, valid_window + 1):
        if hmac.compare_digest(totp(secret, now + offset * PERIOD), code):
            return True
    return False


def provisioning_uri(secret: str, username: str, issuer: str = ISSUER) -> str:
    label = quote(f"{issuer}:{username}")
    return (
        f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"
        f"&digits={DIGITS}&period={PERIOD}&algorithm=SHA1"
    )


def encrypt_secret(secret: str) -> str:
    from backend.security.secrets import encrypt_bytes

    return encrypt_bytes(secret.encode("utf-8")).decode("utf-8")


def decrypt_secret(token: str) -> str:
    if not token:
        return ""
    from backend.security.secrets import decrypt_bytes

    try:
        return decrypt_bytes(token.encode("utf-8")).decode("utf-8")
    except ValueError:
        return ""
