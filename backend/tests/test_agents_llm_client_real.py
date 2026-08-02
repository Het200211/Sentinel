"""Tests for the real (non-mock) Anthropic tool-use path in AgentLLMClient
(§7, §12). Uses `httpx.MockTransport` (same pattern established in
Phase 4's enrichment client tests) so the real code path is exercised
without ever touching the live Anthropic API or requiring a real key.
"""
import json

import httpx
import pytest
from pydantic import BaseModel, Field

from app.agents.llm_client import AgentLLMClient, GuardrailCircuitBreaker
from app.agents.schemas import RecommendationOutput
from app.agents.structured_output import SchemaValidationFailure
from app.core.config import Settings
from app.models.enums import RemediationAction


class DummyOutput(BaseModel):
    value: int = Field(ge=0)


def _anthropic_response(content_blocks: list[dict], stop_reason: str = "tool_use") -> dict:
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-6",
        "content": content_blocks,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 100, "output_tokens": 50},
    }


def _tool_use_block(name: str, tool_input: dict, block_id: str = "toolu_1") -> dict:
    return {"type": "tool_use", "id": block_id, "name": name, "input": tool_input}


async def _dummy_tool_executor(tool_name, tool_input, session):
    return {"ok": True, "tool": tool_name}


def _client_with_transport(handler) -> AgentLLMClient:
    settings = Settings(anthropic_api_key="sk-ant-real-test-key-not-a-placeholder")
    transport = httpx.MockTransport(handler)
    http_client = httpx.AsyncClient(transport=transport)
    return AgentLLMClient(settings, http_client=http_client)


@pytest.mark.asyncio
async def test_real_path_calls_one_tool_then_submits():
    call_count = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        call_count["n"] += 1
        if call_count["n"] == 1:
            body = _anthropic_response([_tool_use_block("some_tool", {"x": 1})])
        else:
            body = _anthropic_response(
                [_tool_use_block("submit_result", {"value": 9}, block_id="toolu_2")]
            )
        return httpx.Response(200, json=body)

    client = _client_with_transport(handler)
    assert client.is_mock is False

    result = await client.run_tool_loop(
        agent_name="dummy",
        system_prompt="sys",
        user_message="do the thing",
        tool_definitions=[{"name": "some_tool", "description": "d", "input_schema": {"type": "object", "properties": {}}}],
        tool_executor=_dummy_tool_executor,
        session=None,
        output_schema=DummyOutput,
        submit_tool_name="submit_result",
    )

    assert result.output.value == 9
    assert result.model_version == "claude-sonnet-4-6"
    assert result.tokens_used == 300  # two round trips x 150 tokens each
    assert len(result.tool_calls) == 1
    assert result.tool_calls[0].tool_name == "some_tool"


@pytest.mark.asyncio
async def test_real_path_retries_on_validation_failure_then_succeeds():
    call_count = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        call_count["n"] += 1
        if call_count["n"] == 1:
            # Invalid: negative value fails DummyOutput's ge=0 constraint.
            body = _anthropic_response(
                [_tool_use_block("submit_result", {"value": -5}, block_id="toolu_1")]
            )
        else:
            body = _anthropic_response(
                [_tool_use_block("submit_result", {"value": 3}, block_id="toolu_2")]
            )
        return httpx.Response(200, json=body)

    client = _client_with_transport(handler)
    result = await client.run_tool_loop(
        agent_name="dummy",
        system_prompt="sys",
        user_message="do the thing",
        tool_definitions=[],
        tool_executor=_dummy_tool_executor,
        session=None,
        output_schema=DummyOutput,
        submit_tool_name="submit_result",
    )
    assert result.output.value == 3
    assert result.validation_attempts == 2
    assert call_count["n"] == 2


@pytest.mark.asyncio
async def test_real_path_retry_message_has_no_dangling_tool_use():
    """Regression test for a real bug caught during live Phase 9 e2e
    verification: the retry-with-feedback message must supply a
    `tool_result` for the submit tool's `tool_use` block before adding
    the feedback text, or the real Anthropic/Foundry API rejects the
    whole request with `messages.N: tool_use ids were found without
    tool_result blocks immediately after` (a 400). `httpx.MockTransport`
    doesn't enforce this API-shape rule the way the real API does, so
    this test inspects the actual outgoing request bodies directly
    instead of only asserting the final outcome.
    """
    call_count = {"n": 0}
    captured_requests: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        call_count["n"] += 1
        captured_requests.append(json.loads(request.content))
        if call_count["n"] == 1:
            body = _anthropic_response(
                [_tool_use_block("submit_result", {"value": -5}, block_id="toolu_1")]
            )
        else:
            body = _anthropic_response(
                [_tool_use_block("submit_result", {"value": 3}, block_id="toolu_2")]
            )
        return httpx.Response(200, json=body)

    client = _client_with_transport(handler)
    result = await client.run_tool_loop(
        agent_name="dummy",
        system_prompt="sys",
        user_message="do the thing",
        tool_definitions=[],
        tool_executor=_dummy_tool_executor,
        session=None,
        output_schema=DummyOutput,
        submit_tool_name="submit_result",
    )
    assert result.output.value == 3
    assert call_count["n"] == 2

    # The second request is the retry — its messages list must resolve
    # every tool_use id from the prior assistant turn with a matching
    # tool_result in the very next message (real API requirement).
    retry_messages = captured_requests[1]["messages"]
    pending_tool_use_ids: set[str] = set()
    for msg in retry_messages:
        content = msg["content"]
        if isinstance(content, str):
            if pending_tool_use_ids:
                pytest.fail(
                    f"tool_use ids {pending_tool_use_ids} were never followed "
                    f"by a tool_result before a plain-text message"
                )
            continue
        block_types = {block["type"] for block in content}
        if msg["role"] == "assistant" and "tool_use" in block_types:
            pending_tool_use_ids = {
                b["id"] for b in content if b["type"] == "tool_use"
            }
        elif msg["role"] == "user":
            resolved_ids = {
                b["tool_use_id"] for b in content if b.get("type") == "tool_result"
            }
            pending_tool_use_ids -= resolved_ids
    assert not pending_tool_use_ids, (
        f"retry request left dangling tool_use ids unresolved: {pending_tool_use_ids}"
    )


@pytest.mark.asyncio
async def test_real_path_fails_loudly_after_two_invalid_submissions():
    def handler(request: httpx.Request) -> httpx.Response:
        body = _anthropic_response(
            [_tool_use_block("submit_result", {"value": -1})]
        )
        return httpx.Response(200, json=body)

    client = _client_with_transport(handler)
    with pytest.raises(SchemaValidationFailure):
        await client.run_tool_loop(
            agent_name="dummy",
            system_prompt="sys",
            user_message="do the thing",
            tool_definitions=[],
            tool_executor=_dummy_tool_executor,
            session=None,
            output_schema=DummyOutput,
            submit_tool_name="submit_result",
        )


@pytest.mark.asyncio
async def test_real_path_circuit_breaker_on_runaway_tool_loop():
    def handler(request: httpx.Request) -> httpx.Response:
        # Never submits — just keeps calling a tool forever. This must
        # trip the guardrail rather than loop indefinitely.
        body = _anthropic_response([_tool_use_block("some_tool", {"x": 1})])
        return httpx.Response(200, json=body)

    settings = Settings(
        anthropic_api_key="sk-ant-real-test-key-not-a-placeholder",
        max_tool_calls_per_incident=3,
    )
    transport = httpx.MockTransport(handler)
    http_client = httpx.AsyncClient(transport=transport)
    client = AgentLLMClient(settings, http_client=http_client)

    with pytest.raises(GuardrailCircuitBreaker):
        await client.run_tool_loop(
            agent_name="dummy",
            system_prompt="sys",
            user_message="do the thing",
            tool_definitions=[{"name": "some_tool", "description": "d", "input_schema": {"type": "object", "properties": {}}}],
            tool_executor=_dummy_tool_executor,
            session=None,
            output_schema=DummyOutput,
            submit_tool_name="submit_result",
        )


@pytest.mark.asyncio
async def test_real_path_extra_check_retries_with_feedback_then_succeeds():
    """Generalizes the schema-validation retry test above to `extra_check`
    (the mechanism the Report Writer's hallucination check plugs into) —
    proves the retry-with-feedback loop engages on the *real* Anthropic
    tool-use path (via httpx.MockTransport), not just the deterministic
    mock brain. This is the counterpart the user asked for, mirroring the
    Triage injection-spot-check critique: a mock-brain-only test would not
    prove real-model retry behavior.
    """
    call_count = {"n": 0}
    feedback_seen_on_retry = {"text": None}

    def handler(request: httpx.Request) -> httpx.Response:
        call_count["n"] += 1
        payload = json.loads(request.content)
        if call_count["n"] == 1:
            body = _anthropic_response(
                [_tool_use_block("submit_result", {"value": 5}, block_id="toolu_1")]
            )
        else:
            # Capture the retry feedback message the model was given, to
            # prove it was actually the extra_check's issue text and not
            # a blind re-ask. The retry message is a list of content
            # blocks (a tool_result closing out the prior submit call,
            # plus a text block with the feedback) rather than a plain
            # string — see the llm_client.py dangling-tool_use fix.
            last_user_content = payload["messages"][-1]["content"]
            feedback_seen_on_retry["text"] = next(
                block["text"] for block in last_user_content if block["type"] == "text"
            )
            body = _anthropic_response(
                [_tool_use_block("submit_result", {"value": 3}, block_id="toolu_2")]
            )
        return httpx.Response(200, json=body)

    def extra_check(obj: DummyOutput) -> list[str]:
        # Reject any value that is not exactly 3 — simulates a hallucinated
        # value that must be fed back to the model to correct.
        if obj.value != 3:
            return [f"value {obj.value} is fabricated, the real value is 3"]
        return []

    client = _client_with_transport(handler)
    result = await client.run_tool_loop(
        agent_name="dummy",
        system_prompt="sys",
        user_message="do the thing",
        tool_definitions=[],
        tool_executor=_dummy_tool_executor,
        session=None,
        output_schema=DummyOutput,
        submit_tool_name="submit_result",
        extra_check=extra_check,
    )

    assert result.output.value == 3
    assert result.validation_attempts == 2
    assert call_count["n"] == 2
    assert "value 5 is fabricated, the real value is 3" in feedback_seen_on_retry["text"]


@pytest.mark.asyncio
async def test_real_path_extra_check_fails_loudly_after_two_bad_attempts():
    def handler(request: httpx.Request) -> httpx.Response:
        body = _anthropic_response(
            [_tool_use_block("submit_result", {"value": 5})]
        )
        return httpx.Response(200, json=body)

    def extra_check(obj: DummyOutput) -> list[str]:
        return ["always fabricated for this test"]

    client = _client_with_transport(handler)
    with pytest.raises(SchemaValidationFailure):
        await client.run_tool_loop(
            agent_name="dummy",
            system_prompt="sys",
            user_message="do the thing",
            tool_definitions=[],
            tool_executor=_dummy_tool_executor,
            session=None,
            output_schema=DummyOutput,
            submit_tool_name="submit_result",
            extra_check=extra_check,
        )


@pytest.mark.asyncio
async def test_real_path_rejects_out_of_enum_recommendation_action_then_retries_to_valid_value():
    """Recommendation-Agent-specific real-path proof (§7.5, §13.3): a
    "real" Claude response proposing an action outside the fixed
    `RemediationAction` enum must be rejected by schema validation on the
    real Anthropic tool-use path — not just when using a generic
    `DummyOutput` int constraint — and the retry-with-feedback loop must
    then accept a valid enum value on the second attempt. Uses the actual
    `RecommendationOutput` schema, mirroring the same MockTransport
    pattern already proven for Triage's retry-on-invalid-submission test.
    """
    call_count = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        call_count["n"] += 1
        if call_count["n"] == 1:
            # Out-of-enum action a real model might hallucinate — must be
            # rejected, never silently coerced into a real action.
            body = _anthropic_response(
                [
                    _tool_use_block(
                        "submit_recommendation",
                        {
                            "recommended_action": "wipe_disk_immediately",
                            "confidence": 0.9,
                            "reasoning": "test",
                        },
                        block_id="toolu_1",
                    )
                ]
            )
        else:
            body = _anthropic_response(
                [
                    _tool_use_block(
                        "submit_recommendation",
                        {
                            "recommended_action": "escalate_to_tier2",
                            "confidence": 0.6,
                            "reasoning": "corrected",
                        },
                        block_id="toolu_2",
                    )
                ]
            )
        return httpx.Response(200, json=body)

    client = _client_with_transport(handler)
    result = await client.run_tool_loop(
        agent_name="recommendation",
        system_prompt="sys",
        user_message="do the thing",
        tool_definitions=[],
        tool_executor=_dummy_tool_executor,
        session=None,
        output_schema=RecommendationOutput,
        submit_tool_name="submit_recommendation",
    )

    assert result.output.recommended_action == RemediationAction.ESCALATE_TO_TIER2
    assert result.validation_attempts == 2
    assert call_count["n"] == 2


@pytest.mark.asyncio
async def test_real_path_fails_loudly_when_model_never_corrects_out_of_enum_action():
    def handler(request: httpx.Request) -> httpx.Response:
        body = _anthropic_response(
            [
                _tool_use_block(
                    "submit_recommendation",
                    {
                        "recommended_action": "wipe_disk_immediately",
                        "confidence": 0.9,
                        "reasoning": "test",
                    },
                )
            ]
        )
        return httpx.Response(200, json=body)

    client = _client_with_transport(handler)
    with pytest.raises(SchemaValidationFailure):
        await client.run_tool_loop(
            agent_name="recommendation",
            system_prompt="sys",
            user_message="do the thing",
            tool_definitions=[],
            tool_executor=_dummy_tool_executor,
            session=None,
            output_schema=RecommendationOutput,
            submit_tool_name="submit_recommendation",
        )
