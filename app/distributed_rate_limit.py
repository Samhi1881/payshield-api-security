"""Redis-backed shared login limiter with atomic, Redis-clock sliding-window enforcement."""
import os
_LUA = """
local t=redis.call('TIME')
local now=tonumber(t[1])+tonumber(t[2])/1000000
local window=tonumber(ARGV[1])
local limit=tonumber(ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now-window)
local count=redis.call('ZCARD',KEYS[1])
if count>=limit then
 local first=redis.call('ZRANGE',KEYS[1],0,0,'WITHSCORES')
 return {0,math.max(1,math.ceil(window-(now-tonumber(first[2]))))}
end
redis.call('ZADD',KEYS[1],now,ARGV[3])
redis.call('EXPIRE',KEYS[1],math.ceil(window)+1)
return {1,0}
"""


def check_distributed_login_attempt(client_key: str) -> tuple[bool, int]:
    url = os.getenv("PAYSHIELD_REDIS_URL")
    if not url:
        from app.rate_limit import check_login_attempt
        return check_login_attempt(client_key)
    try:
        import redis
        client = redis.Redis.from_url(
            url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True
        )
        member = os.urandom(16).hex()
        result = client.eval(_LUA, 1, "payshield:login:" + client_key, 60, 5, member)
        return bool(int(result[0])), int(result[1])
    except Exception:
        if os.getenv("PAYSHIELD_REDIS_FAIL_CLOSED", "true").lower() == "true":
            return False, 5
        from app.rate_limit import check_login_attempt
        return check_login_attempt(client_key)
