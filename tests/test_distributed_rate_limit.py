import sys
from types import SimpleNamespace

from app import distributed_rate_limit


class FakeRedis:
    def __init__(self, result=(1, 0), error=None):
        self.result = result
        self.error = error
        self.calls = []

    def eval(self, script, key_count, key, window, limit, member):
        self.calls.append((script, key_count, key, window, limit, member))
        if self.error:
            raise self.error
        return self.result


def test_distributed_limiter_uses_atomic_redis_script(monkeypatch):
    fake = FakeRedis((1, 0))
    monkeypatch.setenv("PAYSHIELD_REDIS_URL", "rediss://redis.example:6379/0")
    monkeypatch.setitem(sys.modules, "redis", SimpleNamespace(
        Redis=SimpleNamespace(from_url=lambda *args, **kwargs: fake)
    ))

    allowed, retry_after = distributed_rate_limit.check_distributed_login_attempt("127.0.0.1")

    assert (allowed, retry_after) == (True, 0)
    assert fake.calls[0][1:5] == (1, "payshield:login:127.0.0.1", 60, 5)
    assert "redis.call('TIME')" in fake.calls[0][0]


def test_distributed_limiter_fails_closed_when_redis_is_unavailable(monkeypatch):
    fake = FakeRedis(error=ConnectionError("unavailable"))
    monkeypatch.setenv("PAYSHIELD_REDIS_URL", "redis://redis.example:6379/0")
    monkeypatch.setenv("PAYSHIELD_REDIS_FAIL_CLOSED", "true")
    monkeypatch.setitem(sys.modules, "redis", SimpleNamespace(
        Redis=SimpleNamespace(from_url=lambda *args, **kwargs: fake)
    ))

    assert distributed_rate_limit.check_distributed_login_attempt("127.0.0.1") == (False, 5)


def test_distributed_limiter_uses_local_fallback_without_redis_url(monkeypatch):
    monkeypatch.delenv("PAYSHIELD_REDIS_URL", raising=False)
    monkeypatch.setattr(
        "app.rate_limit.check_login_attempt", lambda key: (True, 0)
    )
    assert distributed_rate_limit.check_distributed_login_attempt("127.0.0.1") == (True, 0)
