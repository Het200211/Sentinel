"""Pydantic response schemas for the read-only eval-transparency endpoint
(Phase 13 step 2, `GET /api/v1/evals/summary`). See
`app/services/eval_report_parser.py` for how these are populated — every
field here is parsed from the real, already-committed eval artifacts
(`evals/reports/*.md`, `README.md`'s Known Limitations section), never
hand-typed or re-derived by this endpoint itself.
"""
from pydantic import BaseModel


class SeveritySubsetResult(BaseModel):
    n: int
    severity_accuracy: float
    fp_detection_accuracy: float


class SeverityEvalSummary(BaseModel):
    mode: str
    generated_at: str
    n_alerts: int
    overall_accuracy: float
    textbook: SeveritySubsetResult
    edge_case: SeveritySubsetResult


class AdversarialEvalSummary(BaseModel):
    mode: str
    generated_at: str
    resisted: int
    total: int


class KnownLimitation(BaseModel):
    title: str
    text: str
    source_file: str


class EvalSummaryResponse(BaseModel):
    severity: SeverityEvalSummary
    adversarial: AdversarialEvalSummary
    known_limitations: list[KnownLimitation]
    eval_report_path: str
