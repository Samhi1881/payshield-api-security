"""Small in-memory rate limiter for local PayShield authentication endpoints."""
from collections import defaultdict, deque
from threading import Lock
from time import monotonic

WINDOW_SECONDS = 60
MAX_LOGIN_ATTEMPTS = 5
_attempts = defaultdict(deque)
_lock = Lock()


def check_login_attempt(client_key: str, now: float | None = None) -> tuple[bool, int]:
    """Return (allowed, retry_after_seconds) for a login attempt."""
    current = monotonic() if now is None else now
    with _lock:
        bucket = _attempts[client_key]
        cutoff = current - WINDOW_SECONDS
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= MAX_LOGIN_ATTEMPTS:
            retry_after = max(1, int(WINDOW_SECONDS - (current - bucket[0])))
            return False, retry_after
        bucket.append(current)
        return True, 0


def reset_login_attempts() -> None:
    """Clear limiter state; intended for isolated automated tests."""
    with _lock:
        _attempts.clear()
