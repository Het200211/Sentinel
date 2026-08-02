"""Tests for the Triage Agent's Pydantic output schema (§7.1, §8)."""
import pytest
from pydantic import ValidationError

from app.agents.schemas import TriageOutput


def test_valid_output_parses():
    out = TriageOutput(
        severity="high",
        confidence=0.8,
        is_likely_false_positive=False,
        reasoning="Looks bad.",
        suggested_mitre_techniques=["T1110", "T1078.003"],
    )
    assert out.severity.value == "high"


def test_confidence_out_of_range_rejected():
    with pytest.raises(ValidationError):
        TriageOutput(
            severity="high",
            confidence=1.5,
            is_likely_false_positive=False,
            reasoning="x",
            suggested_mitre_techniques=[],
        )


def test_invalid_severity_rejected():
    with pytest.raises(ValidationError):
        TriageOutput(
            severity="super-bad",
            confidence=0.5,
            is_likely_false_positive=False,
            reasoning="x",
            suggested_mitre_techniques=[],
        )


def test_malformed_mitre_technique_id_rejected():
    with pytest.raises(ValidationError):
        TriageOutput(
            severity="high",
            confidence=0.5,
            is_likely_false_positive=False,
            reasoning="x",
            suggested_mitre_techniques=["this is not a technique id"],
        )


def test_empty_reasoning_rejected():
    with pytest.raises(ValidationError):
        TriageOutput(
            severity="high",
            confidence=0.5,
            is_likely_false_positive=False,
            reasoning="",
            suggested_mitre_techniques=[],
        )
