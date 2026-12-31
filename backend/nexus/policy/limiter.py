"""
Sliding-window rate limits and budgets.

With REDIS_URL set, the window is a Redis sorted set updated by one Lua script,
so the limit holds across replicas and restarts. Without it, the window lives
in this process, which is correct for a single instance only.

If Redis is configured but unreachable the limiter fails closed: a limited call
is refused rather than let through uncounted.
"""
from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import deque

logger = logging.getLogger("nexus.limiter")

_LUA = """
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local window = tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)
if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[2]) then return 0 end
redis.call('ZADD', KEYS[1], now, ARGV[3])
redis.call('PEXPIRE', KEYS[1], window)
return 1
"""


class MemoryLimiter:
    backend = "memory"

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window_seconds: int) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - window_seconds:
                hits.popleft()
            if len(hits) >= limit:
                return False
            hits.append(now)
            if len(self._hits) > 10_000:
                self._hits = {k: v for k, v in self._hits.items() if v and v[-1] > now - 86400}
            return True

    def forget(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)

    def clear(self) -> None:
        self._hits.clear()

    def ping(self) -> bool:
        return True


class RedisLimiter:
    backend = "redis"

    def __init__(self, url: str) -> None:
        import redis

        self._client = redis.Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2)
        self._script = self._client.register_script(_LUA)

    def hit(self, key: str, limit: int, window_seconds: int) -> bool:
        import redis

        try:
            return bool(self._script(keys=[f"nexus:rl:{key}"], args=[window_seconds * 1000, limit, uuid.uuid4().hex]))
        except redis.RedisError as exc:
            logger.error("rate limiter unavailable, refusing limited call: %s", type(exc).__name__)
            return False

    def forget(self, key: str) -> None:
        import redis

        try:
            self._client.delete(f"nexus:rl:{key}")
        except redis.RedisError as exc:
            logger.warning("could not reset a rate limit: %s", type(exc).__name__)

    def clear(self) -> None:
        for key in self._client.scan_iter("nexus:rl:*"):
            self._client.delete(key)

    def ping(self) -> bool:
        import redis

        try:
            return bool(self._client.ping())
        except redis.RedisError:
            return False


_limiter: MemoryLimiter | RedisLimiter = MemoryLimiter()


def configure(redis_url: str | None) -> None:
    global _limiter
    _limiter = RedisLimiter(redis_url) if redis_url else MemoryLimiter()


def get_limiter() -> MemoryLimiter | RedisLimiter:
    return _limiter
