"""Authenticated encryption helper for selected sensitive database fields."""
import os
from cryptography.fernet import Fernet, InvalidToken
def _cipher():
    key=os.getenv("PAYSHIELD_DATA_ENCRYPTION_KEY")
    if not key: raise RuntimeError("PAYSHIELD_DATA_ENCRYPTION_KEY is not configured.")
    try: return Fernet(key.encode("ascii"))
    except (ValueError,UnicodeEncodeError) as exc: raise RuntimeError("Invalid Fernet encryption key.") from exc
def encrypt_value(value:str)->str: return _cipher().encrypt(value.encode()).decode("ascii")
def decrypt_value(value:str)->str:
    try: return _cipher().decrypt(value.encode("ascii")).decode()
    except (InvalidToken,ValueError,UnicodeEncodeError) as exc: raise ValueError("Ciphertext authentication failed.") from exc
