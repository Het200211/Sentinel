"""Tests for the Report Writer's semantic hallucination check
(`app/agents/semantic_hallucination_check.py`) — the LLM-judgment-based
complement to the literal exact-value check, added to close the
documented "paraphrase without a complete literal value" gap.

Covers:
- Mock mode is deterministic (no real model to judge paraphrases, so it
  always reports the narrative as fully grounded) — proven directly, not
  just implied by the module docstring.
- The *real* (non-mock) LLM path, exercised via `httpx.MockTransport`
  (same pattern as `tests/test_agents_llm_client_real.py`), so the
  request/response wiring for the semantic-check sub-call is proven
  end-to-end without needing a real API key or network egress.
- `report_writer._combined_hallucination_check`'s ordering contract: the
  literal check runs first and short-circuits (the semantic check's LLM
  call must not even be attempted) when the literal check already fails,
  and the semantic check's issues are surfaced (and cause a loud failure
  through the real `write_report` path) when the literal check passes but
  the semantic judge flags an ungrounded paraphrase.
"""
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from sqlalchemy import select

from app.agents.llm_client import AgentLLMClient
from app.agents.report_writer import ReportWriterAgent
from app.agents.schemas import ReportOutput
from app.agents.semantic_hallucination_check import check_report_semantic_grounding
from app.agents.structured_output import SchemaValidationFailure
from app.core.config import Settings
from app.models.agent_run import AgentRun
from app.models.alert import Alert
from datetime import datetime, timezone

BASE_TIME = datetime(2026, 9, 1, 12, 0, 0, tzinfo=timezone.utc)


def _make_alert(alert_id: str, **entities) -> Alert:
    return Alert(
        id=alert_id,
        source="test",
        raw_payload={"message": f"Synthetic alert {alert_id}"},
        event_time=BASE_TIME,
        severity_raw="brute_force",
        entities={"ips": [], "hosts": [], "users": [], "hashes": [], **entities},
        mitre_technique_guess=["T1110"],
    )


def _grounded_report() -> ReportOutput:
    return ReportOutput(
        executive_summary="One alert observed.",
        timeline=["Something happened."],
        indicators_of_compromise=[],
        mitre_attack_mapping=["T1110"],
        impact_assessment="Impact.",
        recommended_remediation="Remediate.",
        analyst_notes="",
    )


@pytest.mark.asyncio
async def test_mock_mode_reports_fully_grounded():
    llm = AgentLLMClient(Settings(anthropic_api_key="sk-ant-REPLACE_ME"))
    assert llm.is_mock is True

    issues = await check_report_semantic_grounding(
        _grounded_report(), alert_json=[], enrichment_json=[], llm=llm, session=None
    )

    assert issues == []


def _anthropic_response(content_blocks: list[dict]) -> dict:
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-6",
        "content": content_blocks,
        "stop_reason": "tool_use",
        "stop_sequence": None,
        "usage": {"input_tokens": 100, "output_tokens": 50},
    }


def _tool_use_block(name: str, tool_input: dict) -> dict:
    return {"type": "tool_use", "id": "toolu_1", "name": name, "input": tool_input}


@pytest.mark.asyncio
async def test_real_path_surfaces_ungrounded_paraphrase():
    """Real (non-mock) path via httpx.MockTransport: the model flags a
    paraphrase as ungrounded, and `check_report_semantic_grounding` turns
    that into the expected human-readable issue string."""

    def handler(request: httpx.Request) -> httpx.Response:
        body = _anthropic_response(
            [
                _tool_use_block(
                    "submit_semantic_check",
                    {
                        "ungrounded_claims": [
                            "'several failed login attempts from overseas' — no "
                            "geolocation data appears anywhere in the source data"
                        ]
                    },
                )
            ]
        )
        return httpx.Response(200, json=body)

    settings = Settings(anthropic_api_key="sk-ant-real-test-key-not-a-placeholder")
    transport = httpx.MockTransport(handler)
    http_client = httpx.AsyncClient(transport=transport)
    llm = AgentLLMClient(settings, http_client=http_client)
    assert llm.is_mock is False

    issues = await check_report_semantic_grounding(
        _grounded_report(), alert_json=[], enrichment_json=[], llm=llm, session=None
    )

    assert len(issues) == 1
    assert "Semantic check" in issues[0]
    assert "overseas" in issues[0]


@pytest.mark.asyncio
async def test_literal_check_failure_short_circuits_semantic_check(isolated_db_sessionmaker):
    """When the literal check already fails, the (more expensive) semantic
    check must not even be attempted — proven by patching it to raise if
    called at all."""
    async with isolated_db_sessionmaker() as session:
        alert = _make_alert("rw-sem-1", ips=["203.0.113.5"])
        session.add(alert)
        await session.flush()

        fabricated_report = {
            "executive_summary": "A fabricated summary.",
            "timeline": ["Something happened."],
            "indicators_of_compromise": [{"value": "9.9.9.9", "ioc_type": "ip"}],
            "mitre_attack_mapping": ["T1110"],
            "impact_assessment": "Impact.",
            "recommended_remediation": "Remediate.",
            "analyst_notes": "",
        }

        async def fake_mock_brain(tool_executor, session_arg):
            return fabricated_report, []

        with patch(
            "app.agents.report_writer._build_mock_brain", return_value=fake_mock_brain
        ), patch(
            "app.agents.report_writer.check_report_semantic_grounding",
            new_callable=AsyncMock,
            side_effect=AssertionError("semantic check should not be called"),
        ) as semantic_mock:
            agent = ReportWriterAgent()
            with pytest.raises(SchemaValidationFailure):
                await agent.write_report(alert, session)

            semantic_mock.assert_not_called()


@pytest.mark.asyncio
async def test_semantic_check_failure_fails_the_write_report_run(isolated_db_sessionmaker):
    """When the literal check passes but the semantic judge flags an
    ungrounded paraphrase (on both the initial attempt and the retry), the
    full `write_report` run must fail loudly, exactly like a schema or
    literal-check failure would — proving the semantic check is wired
    into the same retry-then-raise-loudly flow, not a separate weaker
    path."""
    async with isolated_db_sessionmaker() as session:
        alert = _make_alert("rw-sem-2", ips=["203.0.113.5"])
        session.add(alert)
        await session.flush()

        clean_report = {
            "executive_summary": "One alert observed involving 203.0.113.5.",
            "timeline": ["Something happened."],
            "indicators_of_compromise": [{"value": "203.0.113.5", "ioc_type": "ip"}],
            "mitre_attack_mapping": ["T1110"],
            "impact_assessment": "Impact.",
            "recommended_remediation": "Remediate.",
            "analyst_notes": "",
        }

        async def fake_mock_brain(tool_executor, session_arg):
            return clean_report, []

        with patch(
            "app.agents.report_writer._build_mock_brain", return_value=fake_mock_brain
        ), patch(
            "app.agents.report_writer.check_report_semantic_grounding",
            new_callable=AsyncMock,
            return_value=["Semantic check: narrative claim not grounded in source data — fake issue"],
        ):
            agent = ReportWriterAgent()
            with pytest.raises(SchemaValidationFailure) as exc_info:
                await agent.write_report(alert, session)

            assert "Semantic check" in str(exc_info.value)

        result = await session.execute(select(AgentRun).where(AgentRun.agent_name == "report_writer"))
        assert result.scalars().all() == []
