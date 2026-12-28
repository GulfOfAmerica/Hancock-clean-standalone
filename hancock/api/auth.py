from __future__ import annotations

import hmac
import math
import time
from collections import defaultdict, deque

from fastapi import Header, HTTPException, Request

from hancock.config import get_settings

DEFAULT_RATE_LIMIT_WINDOW_S = 60.0


class RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        self._hits.clear()

    def check(self, key: str, limit: int, window_s: float = DEFAULT_RATE_LIMIT_WINDOW_S) -> int:
        if limit <= 0:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded",
                headers={
                    "Retry-After": str(max(1, math.ceil(window_s))),
                    "X-RateLimit-Limit": "0",
                    "X-RateLimit-Remaining": "0",
                },
            )
        now = time.monotonic()
        q = self._hits[key]
        while q and now - q[0] > window_s:
            q.popleft()
        if len(q) >= limit:
            retry_after = max(1, math.ceil(window_s - (now - q[0])))
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded",
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(limit),
                    "X-RateLimit-Remaining": "0",
                },
            )
        q.append(now)
        return max(0, limit - len(q))


rate_limiter = RateLimiter()


async def require_auth(
    request: Request,
    authorization: str | None = Header(default=None),
) -> None:
    settings = get_settings()
    client = request.client.host if request.client else "unknown"
    remaining = rate_limiter.check(client, settings.hancock_rate_limit)
    request.state.rate_limit = {
        "limit": settings.hancock_rate_limit,
        "remaining": remaining,
        "window_s": int(DEFAULT_RATE_LIMIT_WINDOW_S),
    }
    expected = (settings.hancock_api_key or "").strip()
    if not expected:
        return
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Unauthorized: Bearer token required")
    token = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(token, expected):
        raise HTTPException(status_code=401, detail="Unauthorized")
