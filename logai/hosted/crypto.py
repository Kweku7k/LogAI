"""Secrets at rest and passwords.

LOGAI_SECRET_KEY (any long random string) encrypts every stored key and token. Losing it makes
the stored secrets unreadable; users then re-enter them. Passwords use scrypt.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets

from cryptography.fernet import Fernet, InvalidToken

_fernet: Fernet | None = None


def init(secret: str) -> None:
    global _fernet
    if len(secret) < 32:
        raise ValueError("LOGAI_SECRET_KEY must be at least 32 characters")
    key = base64.urlsafe_b64encode(hashlib.sha256(b"logai-hosted|" + secret.encode()).digest())
    _fernet = Fernet(key)


def _f() -> Fernet:
    if _fernet is None:
        raise RuntimeError("crypto.init() was not called")
    return _fernet


def seal(text: str | None) -> bytes | None:
    return _f().encrypt(text.encode()) if text else None


def unseal(blob: bytes | None) -> str:
    if not blob:
        return ""
    try:
        return _f().decrypt(bytes(blob)).decode()
    except InvalidToken:
        return ""


def hint(secret: str) -> str:
    """What the settings page shows of a saved key."""
    return f"saved, ends in {secret[-4:]}" if len(secret) >= 12 else "saved" if secret else ""


_N, _R, _P = 2 ** 14, 8, 1


def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${dk.hex()}"


def check_password(pw: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, dk = stored.split("$")
        got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=32)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got.hex(), dk)


# A real hash to compare against when the email is unknown, so timing doesn't reveal accounts.
DUMMY_HASH = "scrypt$16384$8$1$" + "00" * 16 + "$" + "00" * 32


def token(n: int = 32) -> str:
    return secrets.token_urlsafe(n)
