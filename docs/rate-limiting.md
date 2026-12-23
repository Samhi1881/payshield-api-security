# PayShield login rate limiting

PayShield applies a process-local, in-memory limit to `POST /auth/login`:

- Maximum: 5 attempts per client IP in a rolling 60-second window.
- The sixth attempt in the active window receives HTTP 429.
- A `Retry-After` response header tells the client when to retry.
- Both successful and failed login attempts count toward the limit.

## Important limitations

This is a lightweight educational control, not a production distributed rate limiter. State is held in process memory, resets when the API process restarts, and is not shared across multiple workers or hosts. The client IP is used as the key; reverse-proxy deployments need carefully configured trusted-proxy handling before relying on client IPs. Production systems should use a shared store, monitoring, abuse detection, and carefully designed account-level controls to avoid denial-of-service against legitimate users.

## Verify

Run `python -m pytest -v`. The regression suite includes a test that verifies five failed attempts are accepted for normal authentication processing and the next attempt is throttled with HTTP 429.
