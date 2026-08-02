"""OpenTelemetry tracing setup (§3, §10.10).

Wires a `TracerProvider` with:
- A console-JSON exporter by default (`otel_exporter_otlp_endpoint` unset)
  so traces are visible with zero extra infrastructure, matching §12's
  "runs out of the box, degrades visibly, never requires a service the
  user doesn't have" spirit — the demo doesn't require standing up
  Jaeger/Tempo/an OTel Collector just to see traces.
- An OTLP/gRPC exporter instead, if `otel_exporter_otlp_endpoint` is set
  (e.g. pointed at a local collector or a hosted backend) — no code
  changes needed, just the env var.

`instrument_app(app)` auto-instruments the FastAPI app (one span per HTTP
request) and the `httpx` client (one span per outbound call — enrichment
API calls, and the real Anthropic/Foundry SDK, which is itself built on
httpx). On top of that, `app/agents/graph.py` and `app/agents/llm_client.py`
create explicit child spans for each agent node and each tool call, per
§10.10's "traces around every agent step and tool call" — auto-instrumenting
only the HTTP layer would miss the actual agent/tool structure that makes
the trace useful for debugging *this* system.
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator

from opentelemetry import trace
from opentelemetry.sdk.resources import SERVICE_NAME, Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    ConsoleSpanExporter,
    SimpleSpanProcessor,
)

from app.core.config import Settings

_configured = False


def configure_tracing(settings: Settings | None = None) -> TracerProvider:
    """Configures the global OpenTelemetry TracerProvider. Idempotent —
    safe to call more than once (e.g. once from `app/main.py`, and again
    from tests that want to swap in an in-memory exporter); subsequent
    calls after the first real configuration are no-ops unless
    `force=True`-style test helpers reset `trace._TRACER_PROVIDER` first,
    which is how `tests/test_observability.py` captures spans directly.
    """
    global _configured
    settings = settings or Settings()
    resource = Resource.create({SERVICE_NAME: settings.otel_service_name})
    provider = TracerProvider(resource=resource)

    if settings.otel_exporter_otlp_endpoint:
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import (
            OTLPSpanExporter,
        )

        exporter = OTLPSpanExporter(endpoint=settings.otel_exporter_otlp_endpoint)
        provider.add_span_processor(BatchSpanProcessor(exporter))
    else:
        # Console exporter, one JSON object per span, to stdout — visible
        # in the same place as structlog's JSON logs, correlatable via the
        # trace_id both share (see logging.py's `_add_trace_context`).
        provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))

    trace.set_tracer_provider(provider)
    _configured = True
    return provider


def instrument_app(app: Any) -> None:
    """Auto-instruments the FastAPI app and the httpx client library.
    Called once from `app/main.py` after `configure_tracing()`."""
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor

    FastAPIInstrumentor.instrument_app(app)
    HTTPXClientInstrumentor().instrument()


_tracer = trace.get_tracer("sentinel")


@contextmanager
def agent_span(agent_name: str, **attributes: Any) -> Iterator[None]:
    """Wraps a single agent graph node's execution in a span named
    `agent.<agent_name>` (§10.10 "traces around every agent step"), with
    the alert/incident id and mock-vs-real mode as span attributes so a
    trace viewer shows which agent ran, on what alert, and whether it was
    a real LLM call or the deterministic mock brain (§12)."""
    with _tracer.start_as_current_span(f"agent.{agent_name}") as span:
        for key, value in attributes.items():
            if value is not None:
                span.set_attribute(key, value)
        yield


@contextmanager
def tool_call_span(tool_name: str, **attributes: Any) -> Iterator[None]:
    """Wraps a single tool-use call (real or mock) in a span named
    `tool.<tool_name>` (§10.10 "traces around every ... tool call"),
    nested under the enclosing `agent_span` so a trace viewer shows
    exactly which tools an agent called, in what order, as children of
    that agent's span."""
    with _tracer.start_as_current_span(f"tool.{tool_name}") as span:
        for key, value in attributes.items():
            if value is not None:
                span.set_attribute(key, value)
        yield
