"""Password hashing and standards-compliant HS256 JWT helpers."""
import hashlib
import hmac
import os
import time
import uuid
from typing import Any

import jwt

_APP_ENV = os.getenv("PAYSHIELD_ENV", "development").lower()
_SECRET_VALUE = os.getenv("PAYSHIELD_SECRET")
if _APP_ENV == "production" and not _SECRET_VALUE:
    raise RuntimeError("PAYSHIELD_SECRET must be configured in production.")
if _SECRET_VALUE and len(_SECRET_VALUE) < 32:
    raise RuntimeError("PAYSHIELD_SECRET must contain at least 32 characters.")
if not _SECRET_VALUE:
    _SECRET_VALUE = "local-development-secret-change-me"
_SECRET = _SECRET_VALUE
_TOKEN_TTL = 60 * 60


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    import base64
    return base64.urlsafe_b64encode(salt + digest).decode()


def verify_password(password: str, stored: str) -> bool:
    import base64
    try:
        raw = base64.urlsafe_b64decode(stored.encode())
        salt, expected = raw[:16], raw[16:]
        actual = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def create_token(user_id: int) -> str:
    now = int(time.time())
    payload = {
        "sub": str(user_id),
        "iat": now,
        "exp": now + _TOKEN_TTL,
        "jti": uuid.uuid4().hex,
        "iss": "payshield-api",
        "aud": "payshield-client"
    }
    return jwt.encode(payload, _SECRET, algorithm="HS256")


def read_token(token: str) -> dict[str, Any] | None:
    try:
        payload = jwt.decode(
            token, _SECRET, algorithms=["HS256"],
            issuer="payshield-api", audience="payshield-client",
            options={"require": ["sub", "exp", "iat", "jti", "iss", "aud"]}
        )
        subject = payload.get("sub")
        if not isinstance(subject, str) or not subject.isdigit():
            return None
        payload["sub"] = int(subject)
        if not isinstance(payload.get("jti"), str):
            return None
        return payload
    except (jwt.InvalidTokenError, TypeError, ValueError):
        return None
