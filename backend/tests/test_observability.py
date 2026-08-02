"""Tests for Phase 10 observability (§3, §10.10): structured JSON logging
and OpenTelemetry tracing around agent steps and tool calls.

Rather than asserting on raw stdout text (fragile, and pytest already
captures/discards it on pass), these tests hook directly into the
instrumentation's own APIs: `structlog.testing.capture_logs()` for log
assertions, and an in-memory `SpanExporter` attached to the app's actual
(already-configured-at-import-time) `TracerProvider` for span assertions.
"""
from contextlib import contextmanager
from datetime import datetime, timezone

import pytest
import structlog
from opentelemetry import trace
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)

from app.agents.graph import run_graph
from app.agents.llm_client import AgentLLMClient
from app.core.config import Settings
from app.core.logging import bind_request_context, clear_request_context
from app.models.alert import Alert


def _alert(alert_id: str, category: str, entities: dict) -> Alert:
    return Alert(
        id=alert_id,
        source="test",
        severity_raw=category,
        raw_payload={},
        event_time=datetime.now(timezone.utc),
        entities=entities,
        mitre_technique_guess=["T1110"],
    )


def _attach_in_memory_exporter() -> InMemorySpanExporter:
    """Attaches an in-memory span exporter to whatever TracerProvider is
    currently configured (the real one `app.main` set up at import time —
    see `app/core/tracing.py`), so spans created via `agent_span`/
    `tool_call_span` (which resolve the tracer lazily against this same
    provider) can be inspected directly, without needing to reconfigure
    global tracing or worry about import-order/proxy-tracer subtleties.
    """
    exporter = InMemorySpanExporter()
    provider = trace.get_tracer_provider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    return exporter


@contextmanager
def _capture_logs_with_context():
    """Like `structlog.testing.capture_logs()`, but keeps
    `merge_contextvars` in the processor chain (the stock helper disables
    *all* configured processors, including that one) — needed for any test
    that checks a contextvars-bound field like `request_id` actually ends
    up on the emitted event dict, which is exactly what the request-logging
    middleware relies on for correlation.
    """
    entries: list[dict] = []

    def _capture(logger, method_name, event_dict):
        entries.append(event_dict.copy())
        raise structlog.DropEvent

    old_processors = structlog.get_config()["processors"]
    try:
        structlog.configure(processors=[structlog.contextvars.merge_contextvars, _capture])
        yield entries
    finally:
        structlog.configure(processors=old_processors)


@pytest.mark.asyncio
async def test_structlog_captures_agent_run_log_events():
    """Every agent run emits a start/finish pair of structured log events
    with agent_name, mock flag, and timing/token metadata — not just
    unstructured print statements."""
    from app.agents.schemas import TriageOutput

    async def tool_executor(name, args, session):
        return {}

    async def mock_brain(executor, session):
        output = TriageOutput(
            severity="low",
            confidence=0.5,
            is_likely_false_positive=True,
            reasoning="test",
            suggested_mitre_techniques=[],
        ).model_dump()
        return output, []

    client = AgentLLMClient(Settings(anthropic_api_key="sk-ant-REPLACE_ME"))
    with structlog.testing.capture_logs() as captured:
        await client.run_tool_loop(
            agent_name="triage",
            system_prompt="sys",
            user_message="do it",
            tool_definitions=[],
            tool_executor=tool_executor,
            session=None,
            output_schema=TriageOutput,
            mock_brain=mock_brain,
        )

    events = {entry["event"] for entry in captured}
    assert "agent.run.start" in events
    assert "agent.run.finished" in events
    finished = next(e for e in captured if e["event"] == "agent.run.finished")
    assert finished["agent_name"] == "triage"
    assert finished["mock"] is True
    assert "latency_ms" in finished
    assert "tokens_used" in finished


@pytest.mark.asyncio
async def test_structlog_captures_tool_call_log_events():
    """Every tool call an agent makes (mock or real) is logged with the
    tool name and the calling agent's name, not just the final result."""
    from app.agents.schemas import TriageOutput

    calls = []

    async def tool_executor(name, args, session):
        calls.append(name)
        return {"ok": True}

    async def mock_brain(executor, session):
        await executor("get_asset_context", {"hostname": "h"}, session)
        output = TriageOutput(
            severity="low",
            confidence=0.5,
            is_likely_false_positive=True,
            reasoning="test",
            suggested_mitre_techniques=[],
        ).model_dump()
        return output, []

    client = AgentLLMClient(Settings(anthropic_api_key="sk-ant-REPLACE_ME"))
    with structlog.testing.capture_logs() as captured:
        await client.run_tool_loop(
            agent_name="triage",
            system_prompt="sys",
            user_message="do it",
            tool_definitions=[],
            tool_executor=tool_executor,
            session=None,
            output_schema=TriageOutput,
            mock_brain=mock_brain,
        )

    tool_call_events = [e for e in captured if e["event"] == "agent.tool_call"]
    assert len(tool_call_events) == 1
    assert tool_call_events[0]["tool_name"] == "get_asset_context"
    assert tool_call_events[0]["agent_name"] == "triage"
    assert calls == ["get_asset_context"]


@pytest.mark.asyncio
async def test_request_logging_middleware_binds_request_id(client):
    """Every HTTP response carries an `x-request-id` header, proving the
    request-correlation middleware ran and bound a per-request id (used to
    tag every log line emitted while handling that request)."""
    response = await client.get("/api/v1/health")
    assert response.status_code == 200
    assert "x-request-id" in response.headers
    assert len(response.headers["x-request-id"]) > 0


@pytest.mark.asyncio
async def test_request_logging_middleware_logs_start_and_finish(client):
    with _capture_logs_with_context() as captured:
        response = await client.get("/api/v1/health")
    assert response.status_code == 200
    events = {entry["event"] for entry in captured}
    assert "request.start" in events
    assert "request.finished" in events
    finished = next(e for e in captured if e["event"] == "request.finished")
    assert finished["status_code"] == 200
    assert finished["path"] == "/api/v1/health"
    assert "duration_ms" in finished
    # The same request_id bound by the middleware must appear on both the
    # start and finish log lines (contextvars-based correlation, §10.10).
    start = next(e for e in captured if e["event"] == "request.start")
    assert "request_id" in start
    assert start["request_id"] == finished["request_id"]


def test_bind_and_clear_request_context_round_trip():
    """Sanity check on the low-level contextvars helpers the middleware
    relies on: binding then clearing must not leak context across calls."""
    with _capture_logs_with_context() as captured:
        bind_request_context(request_id="abc-123")
        structlog.get_logger("test").info("inside")
        clear_request_context()
        structlog.get_logger("test").info("outside")

    inside = next(e for e in captured if e["event"] == "inside")
    outside = next(e for e in captured if e["event"] == "outside")
    assert inside["request_id"] == "abc-123"
    assert "request_id" not in outside


@pytest.mark.asyncio
async def test_agent_graph_run_produces_a_span_per_agent_node(isolated_db_sessionmaker):
    """Running the graph (mock mode, one alert so Correlation is skipped)
    must produce a span named `agent.<name>` for every node that actually
    ran (§10.10: "traces around every agent step"), and none for the
    skipped Correlation node, since it never runs."""
    exporter = _attach_in_memory_exporter()
    exporter.clear()

    alert = _alert(
        "obs-graph-test-1", "brute_force", {"ips": [], "hosts": [], "users": [], "hashes": []}
    )
    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()
        await run_graph(alert, session)

    span_names = {span.name for span in exporter.get_finished_spans()}
    assert "agent.triage" in span_names
    assert "agent.report_writer" in span_names
    assert "agent.recommendation" in span_names
    # Correlation is skipped for a lone alert (nothing to correlate against
    # yet) -- no AgentRun is created for it, and correspondingly no span.
    assert "agent.correlation" not in span_names


@pytest.mark.asyncio
async def test_agent_graph_tool_calls_produce_child_spans(isolated_db_sessionmaker):
    """Tool calls made during an agent's mock-brain run (e.g. Triage's
    `get_asset_context`/`get_user_context`/`lookup_similar_past_incidents`)
    must appear as their own `tool.<name>` spans, not just be folded
    silently into the parent agent span."""
    exporter = _attach_in_memory_exporter()
    exporter.clear()

    alert = _alert(
        "obs-graph-test-2",
        "brute_force",
        {"ips": [], "hosts": ["h1"], "users": ["u1"], "hashes": []},
    )
    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()
        await run_graph(alert, session)

    span_names = [span.name for span in exporter.get_finished_spans()]
    tool_spans = [name for name in span_names if name.startswith("tool.")]
    assert tool_spans, f"expected at least one tool.* span, got spans: {span_names}"
