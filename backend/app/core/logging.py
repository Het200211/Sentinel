"""Structured JSON logging setup (§3, §10.10).

Every log line emitted anywhere in the backend (agents, enrichment
clients, API routes, guardrail failures) goes through structlog and is
rendered as a single-line JSON object with a consistent shape:
`timestamp`, `level`, `event` (the message), `logger`, plus whatever
structured key/value context was bound (e.g. `agent_name`, `alert_id`,
`request_id`, `trace_id`). This is what makes the logs machine-parseable
and correlatable with traces, instead of unstructured printf-style text.

`bind_request_context` / `clear_request_context` are used by the
request-logging middleware (see `app/core/middleware.py`) to attach a
per-request `request_id` (and, once a span is active, the current
`trace_id`) to every log line emitted while handling that request,
without every call site having to pass it explicitly.
"""
from __future__ import annotations

import logging
import sys

import structlog

from app.core.config import Settings


def _add_trace_context(logger, method_name, event_dict):
    """Merges the active OpenTelemetry span's trace/span id into every log
    line, if a span is currently active — this is what lets a single log
    line be correlated with the distributed trace it happened inside,
    without every log call site needing to know about tracing at all.
    """
    try:
        from opentelemetry import trace

        span = trace.get_current_span()
        span_context = span.get_span_context()
        if span_context.is_valid:
            event_dict["trace_id"] = format(span_context.trace_id, "032x")
            event_dict["span_id"] = format(span_context.span_id, "016x")
    except Exception:  # noqa: BLE001 - logging must never crash the app
        pass
    return event_dict


def configure_logging(settings: Settings | None = None) -> None:
    """Configures structlog + stdlib logging to both emit single-line JSON
    to stdout. Idempotent — safe to call more than once (e.g. once from
    `app/main.py` at import time, and again from tests that want a fresh
    config with a different log level).
    """
    settings = settings or Settings()

    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
    )

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.add_log_level,
            structlog.stdlib.add_logger_name,
            _add_trace_context,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.stdlib.BoundLogger,
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        # NOT cached on first use: caching would bake in whatever processor
        # chain was active the first time each module-level logger fired,
        # which breaks anything that legitimately reconfigures structlog at
        # runtime (e.g. tests that temporarily swap processors to assert on
        # captured log events). The perf cost of re-resolving the current
        # config on every call is negligible at this app's log volume.
        cache_logger_on_first_use=False,
    )


def bind_request_context(**kwargs) -> None:
    """Binds key/value pairs (e.g. request_id) to structlog's contextvars
    so they appear on every subsequent log line until `clear_request_context`
    is called — used per-request by the logging middleware."""
    structlog.contextvars.bind_contextvars(**kwargs)


def clear_request_context() -> None:
    structlog.contextvars.clear_contextvars()
