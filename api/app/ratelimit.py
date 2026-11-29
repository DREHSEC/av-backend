"""Fixed-window rate limiting backed by Redis.

Each (bucket, client) pair has a counter key that is incremented atomically and
given a TTL in the same MULTI/EXEC transaction (EXPIRE ... NX), so a counter can
never be left without an expiry. The window starts at the first request and the
counter resets when the TTL elapses.
"""
import re
from dataclasses import dataclass
from typing import Callable

SCAN_PATHS = {"/scan", "/scan/test", "/upload/init"}
_COMPLETE_RE = re.compile(r"^/upload/[^/]+/complete$")


@dataclass
class Decision:
    allowed: bool
    limit: int
    remaining: int
    retry_after: int      # seconds until the window resets


def client_ip(request, trust_forwarded: bool = False) -> str:
    """The address to rate-limit by.

    With trust_forwarded, use the last X-Forwarded-For entry: the one appended by
    our own (single) reverse proxy, which a client cannot forge.
    """
    if trust_forwarded:
        forwarded = request.headers.get("x-forwarded-for", "")
        parts = [p.strip() for p in forwarded.split(",") if p.strip()]
        if parts:
            return parts[-1]
    return request.client.host if request.client else "unknown"


def is_scan_request(method: str, path: str) -> bool:
    """Requests that create a scan (expensive: upload, extraction, ClamAV)."""
    return method == "POST" and (path in SCAN_PATHS or bool(_COMPLETE_RE.match(path)))


class RateLimiter:
    def __init__(self, get_redis: Callable, settings):
        self._get_redis = get_redis      # callable so the connection can be swapped (tests)
        self.settings = settings

    @staticmethod
    def _key(bucket: str, ident: str) -> str:
        return f"rl:{bucket}:{ident}"

    async def hit(self, bucket: str, ident: str, limit: int) -> Decision:
        """Count one request and return the decision."""
        redis = self._get_redis()
        key, window = self._key(bucket, ident), self.settings.rate_limit_seconds
        pipe = redis.pipeline(transaction=True)
        pipe.incr(key)
        pipe.expire(key, window, nx=True)
        pipe.ttl(key)
        count, _, ttl = await pipe.execute()
        if ttl < 0:                      # defensive: never leave a counter without expiry
            await redis.expire(key, window)
            ttl = window
        return Decision(count <= limit, limit, max(0, limit - count), max(1, ttl))

    async def peek(self, bucket: str, ident: str, limit: int) -> Decision:
        """Read the current state without counting a request."""
        redis = self._get_redis()
        key = self._key(bucket, ident)
        raw = await redis.get(key)
        count = int(raw) if raw else 0
        ttl = await redis.ttl(key) if count else 0
        return Decision(count < limit, limit, max(0, limit - count), max(1, ttl) if count else 0)
