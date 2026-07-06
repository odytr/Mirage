"""
Per-IP rate limiting middleware for the portal backend.

Applies a sliding-window limit to every route. Implemented as a plain
Starlette middleware - no additional dependencies beyond what FastAPI
already requires.

Limits:
  - 200 requests per 60-second window per IP (all endpoints)
  - /health and /health/full are exempt so orchestrator probes are never blocked

This is a defence-in-depth measure. The portal is loopback-only, but a
runaway script or a misconfigured SSH tunnel could still hammer the API
and starve Elasticsearch connections.
"""

import time
from collections import defaultdict

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

_RATE_WINDOW   = 60    # seconds
_RATE_MAX_HITS = 200   # requests allowed per window per IP
_CLEANUP_EVERY = 300   # evict stale IPs from memory every 5 minutes

# Health probe paths are always exempt - orchestrators must not get 429.
_EXEMPT_PATHS = {"/health", "/health/full"}

# { ip: [monotonic_timestamp, ...] }
_hit_log: dict[str, list[float]] = defaultdict(list)
_last_cleanup: float = 0.0


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        global _last_cleanup

        if request.url.path in _EXEMPT_PATHS:
            return await call_next(request)

        # Prefer the real client IP set by nginx (X-Real-IP), fall back to the
        # direct connection peer. Without this, every request from behind the nginx
        # container would share the same bucket (the nginx container IP).
        ip = (
            request.headers.get("X-Real-IP")
            or request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            or (request.client.host if request.client else "unknown")
        )
        now = time.monotonic()
        cutoff = now - _RATE_WINDOW

        # Evict expired timestamps and record this hit.
        hits = [t for t in _hit_log[ip] if t > cutoff]
        hits.append(now)
        _hit_log[ip] = hits

        # Periodically purge IPs whose entire window has expired so the dict
        # doesn't accumulate entries for every scanner that ever touched the API.
        if now - _last_cleanup > _CLEANUP_EVERY:
            stale = [k for k, v in _hit_log.items() if not v or v[-1] < cutoff]
            for k in stale:
                del _hit_log[k]
            _last_cleanup = now

        if len(hits) > _RATE_MAX_HITS:
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many requests. Slow down."},
                headers={"Retry-After": str(_RATE_WINDOW)},
            )

        return await call_next(request)
