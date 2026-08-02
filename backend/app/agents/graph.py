"""Agent graph (§7, §10.6) — explicit, inspectable state machine wiring
agent nodes together, built with LangGraph per §3's preferred choice.

Phase 6 wires up Triage, Enrichment/Threat-Intel, Correlation, Report
Writer, and Recommendation — every node in §7 except the Human Gate
itself, which is a Phase 7 API-layer concern (approve/reject endpoint),
not a graph node.

Conditional edges (§7, cost control):
- The Enrichment node is skipped entirely when Triage already flagged the
  alert as a likely false positive with confidence >=
  `fp_skip_enrichment_confidence_threshold` (default 0.75) — no point
  spending threat-intel API/token budget enriching an alert Triage is
  already confident is noise (`_route_after_triage`).
- The Correlation node is skipped entirely when this is the only alert in
  the system — there is nothing to correlate against yet
  (`_route_to_correlation`).
- The Report Writer and Recommendation nodes are unconditional: every
  alert gets a report and an advisory recommendation, whether or not it
  was merged into a multi-alert incident.
Both conditional decisions above are real graph-routing decisions, not
just comments.
"""
from __future__ import annotations

from typing import TypedDict

from langgraph.graph import END, StateGraph
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.correlation_agent import CorrelationAgent
from app.agents.enrichment_agent import EnrichmentAgent
from app.agents.recommendation_agent import RecommendationAgent
from app.agents.report_writer import ReportWriterAgent
from app.agents.schemas import CorrelationOutput, EnrichmentOutput, RecommendationOutput, ReportOutput, TriageOutput
from app.agents.triage import TriageAgent
from app.core.config import settings
from app.core.tracing import agent_span
from app.models.agent_run import AgentRun
from app.models.alert import Alert
from app.models.approval import Approval


class SentinelGraphState(TypedDict, total=False):
    alert: Alert
    session: AsyncSession
    triage_output: TriageOutput
    triage_agent_run: AgentRun
    enrichment_output: EnrichmentOutput
    enrichment_agent_run: AgentRun
    enrichment_skipped: bool
    correlation_output: CorrelationOutput
    correlation_agent_run: AgentRun
    correlation_skipped: bool
    report_output: ReportOutput
    report_agent_run: AgentRun
    recommendation_output: RecommendationOutput
    recommendation_agent_run: AgentRun
    approval: Approval


async def _triage_node(state: SentinelGraphState) -> SentinelGraphState:
    agent = TriageAgent()
    with agent_span("triage", alert_id=str(state["alert"].id)):
        output, agent_run = await agent.triage(state["alert"], state["session"])
    return {**state, "triage_output": output, "triage_agent_run": agent_run}


async def _enrichment_node(state: SentinelGraphState) -> SentinelGraphState:
    agent = EnrichmentAgent()
    with agent_span("enrichment", alert_id=str(state["alert"].id)):
        output, agent_run = await agent.enrich(state["alert"], state["session"])
    return {**state, "enrichment_output": output, "enrichment_agent_run": agent_run, "enrichment_skipped": False}


def _route_after_triage(state: SentinelGraphState) -> str:
    triage_output = state["triage_output"]
    if (
        triage_output.is_likely_false_positive
        and triage_output.confidence >= settings.fp_skip_enrichment_confidence_threshold
    ):
        return "skip_enrichment"
    return "enrichment"


async def _skip_enrichment_node(state: SentinelGraphState) -> SentinelGraphState:
    # No AgentRun is created here on purpose — skipping means the agent
    # never ran at all, so there is nothing to trace. `enrichment_skipped`
    # is the explicit signal downstream consumers (API, report writer)
    # should check for, rather than inferring "skipped" from an absent key.
    return {**state, "enrichment_skipped": True}


async def _route_to_correlation(state: SentinelGraphState) -> str:
    session = state["session"]
    total_alerts = (await session.execute(select(func.count()).select_from(Alert))).scalar_one()
    if total_alerts <= 1:
        return "skip_correlation"
    return "correlation"


async def _correlation_node(state: SentinelGraphState) -> SentinelGraphState:
    agent = CorrelationAgent()
    with agent_span("correlation", alert_id=str(state["alert"].id)):
        output, agent_run = await agent.correlate(state["alert"], state["session"])
    return {**state, "correlation_output": output, "correlation_agent_run": agent_run, "correlation_skipped": False}


async def _skip_correlation_node(state: SentinelGraphState) -> SentinelGraphState:
    # Same "no AgentRun means it never ran" convention as skip_enrichment.
    return {**state, "correlation_skipped": True}


async def _report_writer_node(state: SentinelGraphState) -> SentinelGraphState:
    # Unconditional: Report Writer always runs, whether or not this alert
    # was merged into a multi-alert incident (single-alert "incidents"
    # still get a report — ReportWriterAgent._gather_context falls back
    # to just the anchor alert when there is no incident_id).
    agent = ReportWriterAgent()
    with agent_span("report_writer", alert_id=str(state["alert"].id)):
        output, agent_run = await agent.write_report(state["alert"], state["session"])
    return {**state, "report_output": output, "report_agent_run": agent_run}


async def _recommendation_node(state: SentinelGraphState) -> SentinelGraphState:
    # Also unconditional: every alert gets an advisory recommendation
    # written to the Approval table as `pending` (§13.3) — never
    # anything more than that from this node.
    agent = RecommendationAgent()
    with agent_span("recommendation", alert_id=str(state["alert"].id)):
        output, agent_run, approval = await agent.recommend(state["alert"], state["session"])
    return {
        **state,
        "recommendation_output": output,
        "recommendation_agent_run": agent_run,
        "approval": approval,
    }


def build_graph():
    graph = StateGraph(SentinelGraphState)
    graph.add_node("triage", _triage_node)
    graph.add_node("enrichment", _enrichment_node)
    graph.add_node("skip_enrichment", _skip_enrichment_node)
    graph.add_node("correlation", _correlation_node)
    graph.add_node("skip_correlation", _skip_correlation_node)
    graph.add_node("report_writer", _report_writer_node)
    graph.add_node("recommendation", _recommendation_node)
    graph.set_entry_point("triage")
    graph.add_conditional_edges(
        "triage",
        _route_after_triage,
        {"enrichment": "enrichment", "skip_enrichment": "skip_enrichment"},
    )
    graph.add_conditional_edges(
        "enrichment",
        _route_to_correlation,
        {"correlation": "correlation", "skip_correlation": "skip_correlation"},
    )
    graph.add_conditional_edges(
        "skip_enrichment",
        _route_to_correlation,
        {"correlation": "correlation", "skip_correlation": "skip_correlation"},
    )
    graph.add_edge("correlation", "report_writer")
    graph.add_edge("skip_correlation", "report_writer")
    graph.add_edge("report_writer", "recommendation")
    graph.add_edge("recommendation", END)
    return graph.compile()


async def run_graph(alert: Alert, session: AsyncSession) -> SentinelGraphState:
    """Runs the graph as it stands today (Triage -> conditionally
    Enrichment -> conditionally Correlation). Kept as a thin wrapper so
    call sites (the API route, tests) don't need to know about
    LangGraph's invocation API directly, and won't need to change when
    later phases add nodes.
    """
    compiled = build_graph()
    return await compiled.ainvoke({"alert": alert, "session": session})


# Backwards-compatible alias for Phase 6's original Triage-only entry
# point name. Deprecated in favor of `run_graph` now that the graph has
# more than one node — kept only so nothing importing the old name breaks.
run_triage_only = run_graph
