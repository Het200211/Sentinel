"""Generic structured-output validation with retry-on-failure (§8, §13.2).

Every agent's LLM response must be validated against its Pydantic schema.
On the first validation failure, the caller gets one retry, with the
validation error fed back so the model can correct itself. If the retry
also fails, this raises loudly — we never silently pass through
unvalidated LLM output.

`extra_check` (optional) generalizes this to *semantic* checks beyond
Pydantic shape validation — e.g. the Report Writer Agent's hallucination
check (§13.2): does every IOC the report claims actually appear in the
real source data? A failed `extra_check` is treated exactly like a
schema validation failure for retry purposes (one retry with the issue
fed back, then a loud failure) — no separate, weaker code path for
semantic checks.

`extra_check` may be a plain sync function (`list[str]`) or an async one
(`Awaitable[list[str]]`) — the latter is what lets the Report Writer's
combined literal + semantic-similarity hallucination check
(`app/agents/report_writer.py`'s `_combined_hallucination_check`) make a
second LLM call as part of the check itself, while still going through
this exact same retry-then-raise-loudly path, not a separate one.
"""
from __future__ import annotations

import inspect
from typing import Awaitable, Callable, TypeVar

from pydantic import BaseModel, ValidationError

SchemaT = TypeVar("SchemaT", bound=BaseModel)


class SchemaValidationFailure(Exception):
    """Raised when an agent's output fails schema validation and/or an
    `extra_check` twice in a row (initial attempt + one retry) — a hard
    failure, not a silent pass-through.
    """


class ExtraCheckFailure(Exception):
    """Internal signal that `extra_check` rejected an otherwise
    schema-valid output. Caught and folded into the same retry-then-
    raise-loudly flow as a `ValidationError`; never surfaced directly to
    callers of `call_with_validation`.
    """


async def call_with_validation(
    generate_fn: Callable[[str | None], Awaitable[dict]],
    schema: type[SchemaT],
    extra_check: Callable[[SchemaT], list[str] | Awaitable[list[str]]] | None = None,
) -> tuple[SchemaT, int]:
    """Call `generate_fn(feedback)` to get a raw dict, validate it against
    `schema`, then (if provided) run `extra_check` against the validated
    object — `extra_check` returns a list of human-readable issue strings
    (empty list = passed), either directly or via an awaitable. `feedback`
    is None on the first call, and the validation/check error string on
    the retry call. Returns (validated_output, attempt_count).
    """

    async def _validate_and_check(raw: dict) -> SchemaT:
        obj = schema.model_validate(raw)
        if extra_check is not None:
            result = extra_check(obj)
            issues = await result if inspect.isawaitable(result) else result
            if issues:
                raise ExtraCheckFailure("; ".join(issues))
        return obj

    raw = await generate_fn(None)
    try:
        return await _validate_and_check(raw), 1
    except (ValidationError, ExtraCheckFailure) as first_error:
        raw_retry = await generate_fn(str(first_error))
        try:
            return await _validate_and_check(raw_retry), 2
        except (ValidationError, ExtraCheckFailure) as second_error:
            raise SchemaValidationFailure(
                f"Agent output failed schema validation/checks twice. "
                f"First error: {first_error}. Second error: {second_error}."
            ) from second_error
