"""HTTP security headers, request ID correlation, and sliding-window rate limiting."""

from __future__ import annotations

import threading
import time
import uuid
from collections import defaultdict, deque

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from app.core.config import get_settings
from app.core.logging import request_id_var


class RequestIdAndSecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach X-Request-ID and hardened HTTP security headers to every response."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        req_id = req_id[:64]
        token = request_id_var.set(req_id)
        try:
            response = await call_next(request)
        finally:
            request_id_var.reset(token)

        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        response.headers["X-XSS-Protection"] = "0"
        if not request.url.path.endswith(("/docs", "/redoc")):
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        settings = get_settings()
        if settings.is_production:
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        return response


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter (use Redis in multi-replica prod)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            dq = self._buckets[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(window_seconds - (now - dq[0])))
                return False, retry_after
            dq.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Apply per-IP rate limiting with stricter thresholds on authentication routes."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        settings = get_settings()
        path = request.url.path
        if path.endswith(("/health", "/health/live", "/health/ready")):
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        is_auth = "/auth/login" in path or "/auth/register" in path or "/auth/forgot-password" in path
        limit = settings.auth_rate_limit_per_minute if is_auth else settings.rate_limit_per_minute

        bucket_key = f"{client_ip}:{'auth' if is_auth else 'api'}"
        allowed, retry_after = rate_limiter.allow(bucket_key, limit=limit, window_seconds=60)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={
                    "error": {
                        "code": "RATE_LIMITED",
                        "message": "Too many requests. Please wait before retrying.",
                    }
                },
                headers={"Retry-After": str(retry_after)},
            )
        return await call_next(request)
