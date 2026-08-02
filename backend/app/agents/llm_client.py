"""LLM client for agent nodes (§7, §12).

Mirrors the enrichment client mock/degraded-mode pattern: `is_placeholder`
is checked before any real Anthropic client is constructed, so the mock
path never touches the network and tests never require a real API key.

`AgentLLMClient.run_tool_loop()` implements the actual "agent" behavior —
an agentic loop calling Claude's tool use, executing whichever
information-gathering tools the model asks for, until it calls the
designated `submit_result` tool with its final structured output (or the
guardrail tool-call cap is hit, in which case this fails loudly rather
than looping forever — §8 cost/rate guardrails).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.structured_output import call_with_validation
from app.core.config import Settings, is_placeholder
from app.core.tracing import tool_call_span
from pydantic import BaseModel

logger = structlog.get_logger(__name__)


class GuardrailCircuitBreaker(Exception):
    """Raised when an agent run exceeds max_tool_calls_per_incident without
    producing a final answer — a runaway-loop protection (§8), not a
    validation failure.
    """


@dataclass
class ToolCallRecord:
    tool_name: str
    arguments: dict[str, Any]
    result: dict[str, Any]
    success: bool
    error: str | None = None


@dataclass
class AgentRunResult:
    output: BaseModel
    tool_calls: list[ToolCallRecord] = field(default_factory=list)
    tokens_used: int = 0
    model_version: str = "mock"
    validation_attempts: int = 1
    latency_ms: int = 0


ToolExecutor = Callable[[str, dict[str, Any], AsyncSession], Awaitable[dict[str, Any]]]
MockBrain = Callable[[ToolExecutor, AsyncSession], Awaitable[tuple[dict, list[ToolCallRecord]]]]


class AgentLLMClient:
    """Thin wrapper selecting mock vs real Anthropic tool-use, per §12."""

    def __init__(self, settings: Settings | None = None, http_client=None):
        self.settings = settings or Settings()
        self.is_mock = is_placeholder(self.settings.anthropic_api_key)
        self._anthropic_client = None
        if not self.is_mock:
            import anthropic

            foundry_resource = getattr(self.settings, "anthropic_foundry_resource", "") or ""
            if foundry_resource and not is_placeholder(foundry_resource):
                # Route through a Microsoft Foundry (Azure AI Foundry) Claude
                # deployment instead of api.anthropic.com directly. This
                # dedicated SDK class builds the correct
                # `https://<resource>.services.ai.azure.com/anthropic/`
                # base URL and sends both `x-api-key`/`api-key` headers
                # itself — no manual base_url/header wiring needed here.
                self._anthropic_client = anthropic.AsyncAnthropicFoundry(
                    resource=foundry_resource,
                    api_key=self.settings.anthropic_api_key,
                    http_client=http_client,
                )
            else:
                self._anthropic_client = anthropic.AsyncAnthropic(
                    api_key=self.settings.anthropic_api_key,
                    http_client=http_client,
                )

    async def run_tool_loop(
        self,
        *,
        agent_name: str,
        system_prompt: str,
        user_message: str,
        tool_definitions: list[dict[str, Any]],
        tool_executor: ToolExecutor,
        session: AsyncSession,
        output_schema: type[BaseModel],
        submit_tool_name: str = "submit_result",
        mock_brain: MockBrain | None = None,
        extra_check: Callable[[BaseModel], list[str] | Awaitable[list[str]]] | None = None,
    ) -> AgentRunResult:
        started = time.monotonic()
        max_tool_calls = self.settings.max_tool_calls_per_incident

        async def traced_tool_executor(tool_name: str, tool_input: dict, sess: AsyncSession) -> dict:
            # Wraps every tool call (mock or real path) in a span named
            # `tool.<tool_name>` (§10.10) and a structured log line, so the
            # trace/log record every information-gathering call an agent
            # makes, not just the top-level agent step.
            with tool_call_span(tool_name, agent_name=agent_name, mock=self.is_mock):
                logger.info("agent.tool_call", agent_name=agent_name, tool_name=tool_name)
                return await tool_executor(tool_name, tool_input, sess)

        logger.info("agent.run.start", agent_name=agent_name, mock=self.is_mock)
        if self.is_mock:
            result = await self._run_mock(
                mock_brain, traced_tool_executor, session, output_schema, extra_check
            )
        else:
            result = await self._run_real(
                system_prompt=system_prompt,
                user_message=user_message,
                tool_definitions=tool_definitions,
                tool_executor=traced_tool_executor,
                session=session,
                output_schema=output_schema,
                submit_tool_name=submit_tool_name,
                max_tool_calls=max_tool_calls,
                model=self.settings.anthropic_model,
                max_tokens=self.settings.max_tokens_per_agent_run,
                extra_check=extra_check,
            )
        result.latency_ms = int((time.monotonic() - started) * 1000)
        logger.info(
            "agent.run.finished",
            agent_name=agent_name,
            mock=self.is_mock,
            latency_ms=result.latency_ms,
            tokens_used=result.tokens_used,
            validation_attempts=result.validation_attempts,
            tool_call_count=len(result.tool_calls),
        )
        return result

    async def _run_mock(
        self,
        mock_brain: MockBrain | None,
        tool_executor: ToolExecutor,
        session: AsyncSession,
        output_schema: type[BaseModel],
        extra_check: Callable[[BaseModel], list[str] | Awaitable[list[str]]] | None = None,
    ) -> AgentRunResult:
        if mock_brain is None:
            raise ValueError("mock_brain is required when running in mock mode")

        raw_output, tool_calls = await mock_brain(tool_executor, session)

        async def generate_fn(feedback: str | None) -> dict:
            # Deterministic mock brain: feedback is only meaningful for a
            # real model. If schema validation ever failed here it would
            # indicate a bug in the mock brain itself, so we just resubmit
            # the same output — this path is exercised directly by unit
            # tests using a stub generate_fn, not through this mock brain.
            return raw_output

        validated, attempts = await call_with_validation(generate_fn, output_schema, extra_check)
        return AgentRunResult(
            output=validated,
            tool_calls=tool_calls,
            tokens_used=0,
            model_version="mock",
            validation_attempts=attempts,
        )

    async def _run_real(
        self,
        *,
        system_prompt: str,
        user_message: str,
        tool_definitions: list[dict[str, Any]],
        tool_executor: ToolExecutor,
        session: AsyncSession,
        output_schema: type[BaseModel],
        submit_tool_name: str,
        max_tool_calls: int,
        model: str,
        max_tokens: int,
        extra_check: Callable[[BaseModel], list[str] | Awaitable[list[str]]] | None = None,
    ) -> AgentRunResult:
        submit_tool = {
            "name": submit_tool_name,
            "description": "Submit your final structured result. Call this exactly once, when you are done gathering information.",
            "input_schema": output_schema.model_json_schema(),
        }
        tools = [*tool_definitions, submit_tool]
        messages: list[dict[str, Any]] = [{"role": "user", "content": user_message}]
        tool_call_records: list[ToolCallRecord] = []
        total_tokens = 0
        tool_calls_made = 0
        # Tracks the tool_use id of the most recent submit-tool call so a
        # validation-failure retry can supply the matching tool_result
        # (see the `feedback is not None` branch below) — the Anthropic
        # API requires every tool_use block to be followed by a
        # tool_result for the same id in the very next message, and the
        # submit tool call itself is never given one on the "happy path"
        # (we return immediately instead of looping again), so a retry
        # that just appends a new user text message leaves that tool_use
        # dangling and the API rejects the whole request with a 400.
        pending_submit_tool_use_id: str | None = None

        async def generate_fn(feedback: str | None) -> dict:
            nonlocal total_tokens, tool_calls_made, pending_submit_tool_use_id
            if feedback is not None:
                feedback_text = (
                    f"Your previous submission failed validation with this "
                    f"error, please correct it and call {submit_tool_name} "
                    f"again: {feedback}"
                )
                if pending_submit_tool_use_id is not None:
                    # Close out the dangling submit tool_use with a
                    # tool_result before/alongside the feedback text, in
                    # the same user message (both are just content blocks).
                    messages.append(
                        {
                            "role": "user",
                            "content": [
                                {
                                    "type": "tool_result",
                                    "tool_use_id": pending_submit_tool_use_id,
                                    "content": "Rejected: failed validation, see following message.",
                                    "is_error": True,
                                },
                                {"type": "text", "text": feedback_text},
                            ],
                        }
                    )
                else:
                    messages.append({"role": "user", "content": feedback_text})

            while True:
                if tool_calls_made > max_tool_calls:
                    raise GuardrailCircuitBreaker(
                        f"Exceeded max_tool_calls_per_incident ({max_tool_calls}) "
                        "without a final submission."
                    )
                response = await self._anthropic_client.messages.create(
                    model=model,
                    max_tokens=max_tokens,
                    system=system_prompt,
                    messages=messages,
                    tools=tools,
                )
                total_tokens += response.usage.input_tokens + response.usage.output_tokens
                messages.append({"role": "assistant", "content": response.model_dump()["content"]})

                submitted = None
                submitted_tool_use_id = None
                tool_results = []
                for block in response.content:
                    if block.type != "tool_use":
                        continue
                    if block.name == submit_tool_name:
                        submitted = block.input
                        submitted_tool_use_id = block.id
                        continue
                    tool_calls_made += 1
                    try:
                        result = await tool_executor(block.name, block.input, session)
                        success, error = True, None
                    except Exception as exc:  # noqa: BLE001 - record and continue
                        result, success, error = {}, False, str(exc)
                    tool_call_records.append(
                        ToolCallRecord(
                            tool_name=block.name,
                            arguments=block.input,
                            result=result,
                            success=success,
                            error=error,
                        )
                    )
                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": str(result),
                        }
                    )

                if submitted is not None:
                    pending_submit_tool_use_id = submitted_tool_use_id
                    return submitted
                if tool_results:
                    messages.append({"role": "user", "content": tool_results})
                    continue
                # Model stopped without calling any tool and without
                # submitting — nothing more we can do productively.
                raise GuardrailCircuitBreaker(
                    f"{submit_tool_name} was never called and no further tool "
                    "use was requested."
                )

        validated, attempts = await call_with_validation(generate_fn, output_schema, extra_check)
        return AgentRunResult(
            output=validated,
            tool_calls=tool_call_records,
            tokens_used=total_tokens,
            model_version=model,
            validation_attempts=attempts,
        )
