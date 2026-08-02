"""Request-correlation logging middleware (§10.10).

Every inbound HTTP request gets a UUID `request_id`, bound into structlog's
contextvars for the duration of the request so every log line emitted while
handling it (including deep inside an agent run several calls down) carries
that same `request_id` — this is what makes "show me every log line for
this one API call" possible without threading an id through every function
signature by hand. A `request.start` / `request.finished` (or
`request.failed`) pair is also logged for every request, with method,
path, status code, and duration, so basic request-level observability
exists even with no APM/tracing backend attached.
"""
from __future__ import annotations

import time
import uuid

import structlog
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from app.core.logging import bind_request_context, clear_request_context

logger = structlog.get_logger(__name__)


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get("x-request-id", str(uuid.uuid4()))
        bind_request_context(request_id=request_id)
        started = time.monotonic()
        logger.info("request.start", method=request.method, path=request.url.path)
        try:
            response = await call_next(request)
        except Exception:
            duration_ms = int((time.monotonic() - started) * 1000)
            logger.exception(
                "request.failed",
                method=request.method,
                path=request.url.path,
                duration_ms=duration_ms,
            )
            clear_request_context()
            raise
        duration_ms = int((time.monotonic() - started) * 1000)
        logger.info(
            "request.finished",
            method=request.method,
            path=request.url.path,
            status_code=response.status_code,
            duration_ms=duration_ms,
        )
        response.headers["x-request-id"] = request_id
        clear_request_context()
        return response
