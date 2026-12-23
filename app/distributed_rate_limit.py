"""Redis-backed shared login limiter with atomic sliding-window enforcement."""
import os, time
_LUA = """
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', tonumber(ARGV[1])-tonumber(ARGV[2]))
local count=redis.call('ZCARD',KEYS[1])
if count>=tonumber(ARGV[3]) then
 local first=redis.call('ZRANGE',KEYS[1],0,0,'WITHSCORES')
 return {0,math.max(1,math.ceil(tonumber(ARGV[2])-(tonumber(ARGV[1])-tonumber(first[2]))))}
end
redis.call('ZADD',KEYS[1],ARGV[1],ARGV[4]); redis.call('EXPIRE',KEYS[1],tonumber(ARGV[2])+1)
return {1,0}
"""
def check_distributed_login_attempt(client_key: str) -> tuple[bool,int]:
    url=os.getenv("PAYSHIELD_REDIS_URL")
    if not url:
        from app.rate_limit import check_login_attempt
        return check_login_attempt(client_key)
    try:
        import redis
        now=time.time()
        client=redis.Redis.from_url(url,socket_connect_timeout=2,socket_timeout=2,decode_responses=True)
        result=client.eval(_LUA,1,"payshield:login:"+client_key,now,60,5,f"{now}:{os.urandom(8).hex()}")
        return bool(int(result[0])),int(result[1])
    except Exception:
        if os.getenv("PAYSHIELD_REDIS_FAIL_CLOSED","true").lower()=="true": return False,5
        from app.rate_limit import check_login_attempt
        return check_login_attempt(client_key)
