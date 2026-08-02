"""Pydantic schemas for structured agent output (§7, §8).

Every agent's LLM response is validated against one of these schemas
before it's trusted anywhere else in the system — on validation failure,
the agent retries once with the validation error fed back to the model,
then fails loudly (§8, §13.2). Never silently pass through unvalidated
LLM output.
"""
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import RemediationAction, Severity


class _StrictOutput(BaseModel):
    """Base class for every agent's structured-output schema.

    `extra="forbid"` means any field the model emits that isn't part of
    the declared contract (e.g. a prompt-injected attempt to smuggle a
    `"decision": "approved"` or `"status": "executed"` key alongside a
    legitimate Correlation/Report field) fails Pydantic validation
    immediately with a `ValidationError`, instead of being silently
    ignored (pydantic v2's default `extra="ignore"`) or accidentally
    accepted. This is on top of the fact that none of these schemas has
    an approval/decision/execution field to begin with — see §13.3 and
    `app/models/approval.py`.
    """

    model_config = ConfigDict(extra="forbid")


class IndicatorAssessment(_StrictOutput):
    """One enriched indicator's consolidated risk view, cited back to the
    real EnrichmentResult rows the Enrichment Agent actually looked at
    (never a fabricated indicator — enforced by
    `indicators_reference_real_lookups` in `enrichment_agent.py`)."""

    indicator: str
    indicator_type: str = Field(description="e.g. 'ip' or 'hash'")
    sources_checked: list[str] = Field(default_factory=list)
    risk_score: float | None = Field(default=None, ge=0.0, le=1.0)
    is_malicious: bool


class EnrichmentOutput(_StrictOutput):
    """Structured output contract for the Enrichment/Threat-Intel Agent
    (§7.2) — a consolidated IOC risk profile, not raw per-source dumps."""

    overall_risk_score: float = Field(ge=0.0, le=1.0)
    any_indicator_malicious: bool
    indicators: list[IndicatorAssessment] = Field(default_factory=list)
    summary: str = Field(min_length=1, max_length=4000)


class CorrelationOutput(_StrictOutput):
    """Structured output contract for the Correlation Agent (§7.3). A
    merge decision, not a merge action — the caller (`correlation_agent.py`)
    is responsible for actually setting `Alert.incident_id`, and does so
    without ever touching any other Alert field (see that module's
    docstring for the non-destructive merge guarantee)."""

    is_same_incident: bool
    related_alert_ids: list[str] = Field(
        default_factory=list,
        description="Alert IDs (excluding the anchor alert) judged to be part of the same incident.",
    )
    confidence: float = Field(ge=0.0, le=1.0)
    attack_chain_narrative: str = Field(
        min_length=1,
        max_length=4000,
        description="Narrative of the attack chain if one is detected, or a brief explanation if not.",
    )


class IOCClaim(_StrictOutput):
    """One IOC the Report Writer Agent explicitly claims in its
    "Indicators of Compromise" section. Structured (not free text) so the
    hallucination check (§13.2, `app/agents/hallucination_check.py`) can
    verify it deterministically against real source data by exact value
    + declared type, rather than trying to regex-guess intent out of
    prose for this section."""

    value: str
    ioc_type: str = Field(description="One of: ip, hash, domain, username, other.")

    @field_validator("ioc_type")
    @classmethod
    def ioc_type_is_known(cls, value: str) -> str:
        allowed = {"ip", "hash", "domain", "username", "other"}
        if value not in allowed:
            raise ValueError(f"ioc_type must be one of {sorted(allowed)}, got '{value}'")
        return value


class ReportOutput(_StrictOutput):
    """Structured output contract for the Report Writer Agent (§7.4).

    `analyst_notes` is intentionally always empty from the agent — it
    exists purely as a human-fill-in field in the UI (§7.4 explicit spec
    requirement), never populated by the LLM.
    """

    executive_summary: str = Field(min_length=1, max_length=4000)
    timeline: list[str] = Field(default_factory=list, description="Chronological narrative entries.")
    indicators_of_compromise: list[IOCClaim] = Field(default_factory=list)
    mitre_attack_mapping: list[str] = Field(default_factory=list)
    impact_assessment: str = Field(min_length=1, max_length=4000)
    recommended_remediation: str = Field(min_length=1, max_length=4000)
    analyst_notes: str = Field(default="", max_length=0)

    @field_validator("mitre_attack_mapping")
    @classmethod
    def techniques_look_like_ids(cls, value: list[str]) -> list[str]:
        for technique_id in value:
            if not technique_id.startswith("T") or len(technique_id) < 5:
                raise ValueError(
                    f"'{technique_id}' does not look like a MITRE technique ID (expected e.g. 'T1110')"
                )
        return value


class SemanticCheckOutput(_StrictOutput):
    """Structured output contract for the Report Writer's *semantic*
    hallucination check (`app/agents/semantic_hallucination_check.py`) —
    a second, independent LLM call that judges whether any narrative
    claim (literal or paraphrased) is ungrounded in the real source data.
    An empty `ungrounded_claims` list means every claim, including
    paraphrases, is judged supported."""

    ungrounded_claims: list[str] = Field(
        default_factory=list,
        max_length=50,
        description=(
            "Short quotes/paraphrases of narrative claims that are NOT "
            "supported by the real source data, each with a brief reason. "
            "Empty if every claim is grounded."
        ),
    )


class TriageOutput(_StrictOutput):
    """Structured output contract for the Triage Agent (§7.1)."""

    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    is_likely_false_positive: bool
    reasoning: str = Field(min_length=1, max_length=4000)
    suggested_mitre_techniques: list[str] = Field(default_factory=list)

    @field_validator("suggested_mitre_techniques")
    @classmethod
    def techniques_look_like_ids(cls, value: list[str]) -> list[str]:
        # Loose shape check (e.g. "T1110" or "T1110.001") — not a full
        # MITRE ID validator, just guards against obviously malformed
        # output (empty strings, prose sentences) reaching downstream code.
        for technique_id in value:
            if not technique_id.startswith("T") or len(technique_id) < 5:
                raise ValueError(
                    f"'{technique_id}' does not look like a MITRE technique ID (expected e.g. 'T1110')"
                )
        return value


class RecommendationOutput(_StrictOutput):
    """Structured output contract for the Recommendation Agent (§7.5,
    §13.3). `recommended_action` is typed as the `RemediationAction`
    enum, not a bare string — Pydantic enforces this at validation time,
    so any value outside the fixed six-action set fails schema
    validation and is fed back to the model as retry feedback (or raises
    `SchemaValidationFailure` after the second failed attempt), exactly
    like every other malformed field on every other agent. There is no
    free-form action field anywhere in this schema; a model cannot
    "propose" an arbitrary shell command or action name even if it tried.
    """

    recommended_action: RemediationAction
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str = Field(min_length=1, max_length=4000)
