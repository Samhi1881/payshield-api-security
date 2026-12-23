"""Small, dependency-light authentication helpers for the PayShield demo."""
import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from typing import Any

_APP_ENV = os.getenv("PAYSHIELD_ENV", "development").lower()
_SECRET_VALUE = os.getenv("PAYSHIELD_SECRET")
if _APP_ENV == "production" and not _SECRET_VALUE:
    raise RuntimeError("PAYSHIELD_SECRET must be configured in production.")
if _SECRET_VALUE and len(_SECRET_VALUE) < 32:
    raise RuntimeError("PAYSHIELD_SECRET must contain at least 32 characters.")
if not _SECRET_VALUE:
    # Deliberately fixed local-only key; never use this fallback in deployment.
    _SECRET_VALUE = "local-development-secret-change-me"
_SECRET = _SECRET_VALUE.encode()
_TOKEN_TTL = 60 * 60


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return base64.urlsafe_b64encode(salt + digest).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        raw = base64.urlsafe_b64decode(stored.encode())
        salt, expected = raw[:16], raw[16:]
        actual = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def create_token(user_id: int) -> str:
    payload = {"sub": user_id, "exp": int(time.time()) + _TOKEN_TTL, "jti": uuid.uuid4().hex}
    body = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode()
    ).decode().rstrip("=")
    signature = hmac.new(_SECRET, body.encode(), hashlib.sha256).digest()
    sig = base64.urlsafe_b64encode(signature).decode().rstrip("=")
    return f"{body}.{sig}"


def read_token(token: str) -> dict[str, Any] | None:
    try:
        body, supplied_sig = token.split(".", 1)
        expected = base64.urlsafe_b64encode(
            hmac.new(_SECRET, body.encode(), hashlib.sha256).digest()
        ).decode().rstrip("=")
        if not hmac.compare_digest(supplied_sig, expected):
            return None
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        if not isinstance(payload.get("sub"), int) or not isinstance(payload.get("jti"), str) or payload.get("exp", 0) < time.time():
            return None
        return payload
    except (ValueError, TypeError, json.JSONDecodeError):
        return None
