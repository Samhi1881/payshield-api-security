"""Authenticated encryption and keyed lookup fingerprints for sensitive fields."""
import base64
import hashlib
import hmac
import os

from cryptography.fernet import Fernet, InvalidToken


def _key():
    key = os.getenv("PAYSHIELD_DATA_ENCRYPTION_KEY")
    if not key:
        raise RuntimeError("PAYSHIELD_DATA_ENCRYPTION_KEY is not configured.")
    try:
        decoded = base64.urlsafe_b64decode(key.encode("ascii"))
        Fernet(key.encode("ascii"))
        if len(decoded) != 32:
            raise ValueError("Fernet key must decode to 32 bytes.")
        return decoded
    except (ValueError, UnicodeEncodeError) as exc:
        raise RuntimeError("Invalid Fernet encryption key.") from exc


def _cipher():
    return Fernet(os.getenv("PAYSHIELD_DATA_ENCRYPTION_KEY", "").encode("ascii"))


def encrypt_value(value: str) -> str:
    _key()
    return _cipher().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_value(value: str) -> str:
    _key()
    try:
        return _cipher().decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeEncodeError) as exc:
        raise ValueError("Ciphertext authentication failed.") from exc


def is_encrypted(value: str) -> bool:
    return isinstance(value, str) and value.startswith("gAAAA")


def token_fingerprint(value: str) -> str:
    """Stable keyed digest for uniqueness; never store the raw token as an index."""
    if os.getenv("PAYSHIELD_DATA_ENCRYPTION_KEY"):
        key = _key()
    elif os.getenv("PAYSHIELD_ENV", "development").lower() == "production":
        raise RuntimeError("PAYSHIELD_DATA_ENCRYPTION_KEY is required in production.")
    else:
        # Local demo fallback only; configure the key to use keyed fingerprints.
        key = b"payshield-local-development-fingerprint"
    return hmac.new(key, b"payshield-token-lookup:" + value.encode("utf-8"),
                    hashlib.sha256).hexdigest()
