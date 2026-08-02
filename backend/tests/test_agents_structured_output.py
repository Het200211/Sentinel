"""Tests for the generic structured-output validation + retry-on-failure
helper (§8, §13.2) — this is the mechanism every agent's LLM response
must go through: validate, retry once with feedback on failure, then fail
loudly (never silently pass through unvalidated output).
"""
import pytest
from pydantic import BaseModel

from app.agents.structured_output import SchemaValidationFailure, call_with_validation


class Dummy(BaseModel):
    value: int


@pytest.mark.asyncio
async def test_succeeds_on_first_try():
    calls = []

    async def generate_fn(feedback):
        calls.append(feedback)
        return {"value": 42}

    result, attempts = await call_with_validation(generate_fn, Dummy)
    assert result.value == 42
    assert attempts == 1
    assert calls == [None]


@pytest.mark.asyncio
async def test_retries_once_with_feedback_and_succeeds():
    calls = []

    async def generate_fn(feedback):
        calls.append(feedback)
        if feedback is None:
            return {"value": "not-an-int"}  # fails validation
        return {"value": 7}

    result, attempts = await call_with_validation(generate_fn, Dummy)
    assert result.value == 7
    assert attempts == 2
    assert calls[0] is None
    assert calls[1] is not None  # fed the validation error back


@pytest.mark.asyncio
async def test_fails_loudly_after_second_failure():
    async def generate_fn(feedback):
        return {"value": "still-not-an-int"}

    with pytest.raises(SchemaValidationFailure):
        await call_with_validation(generate_fn, Dummy)
