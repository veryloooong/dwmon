from asyncio import timeout
from hashlib import sha256
from math import ceil

from redis.asyncio import Redis

_WINDOW_MS = 60_000
_IP_LIMIT = 30
_IP_USERNAME_LIMIT = 5

_CHECK_AND_COUNT = """
local retry_ms = 0
for index, key in ipairs(KEYS) do
    local count = tonumber(redis.call('GET', key) or '0')
    if count >= tonumber(ARGV[index]) then
        retry_ms = math.max(retry_ms, redis.call('PTTL', key), 1)
    end
end
if retry_ms > 0 then
    return retry_ms
end
for _, key in ipairs(KEYS) do
    if redis.call('INCR', key) == 1 then
        redis.call('PEXPIRE', key, ARGV[3])
    end
end
return 0
"""


class LoginRateLimiter:
    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def retry_after(self, client_ip: str, username: str) -> int:
        ip_key = sha256(client_ip.encode()).hexdigest()
        normalized = username.strip().casefold()
        pair_key = sha256(f"{client_ip}\0{normalized}".encode()).hexdigest()

        async with timeout(2):
            retry_ms = await self._redis.eval(
                _CHECK_AND_COUNT, 2, f"dwmon:login:ip:{ip_key}", f"dwmon:login:pair:{pair_key}",
                _IP_LIMIT, _IP_USERNAME_LIMIT, _WINDOW_MS,
            )
        return ceil(retry_ms / 1000)
