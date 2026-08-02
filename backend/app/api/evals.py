"""Read-only eval-transparency API (Phase 13 step 2).

`GET /api/v1/evals/summary` is the sole route here — it returns the real,
current severity/adversarial eval numbers and disclosed known limitations,
parsed live from the committed eval artifacts on disk (see
`app/services/eval_report_parser.py`). No write path, no new state, no
side effects — this exists purely so the frontend's Guardrails page can
show genuine numbers instead of a stale hand-copied snapshot.
"""
from fastapi import APIRouter, HTTPException

from app.schemas.evals import EvalSummaryResponse
from app.services.eval_report_parser import EvalReportParseError, build_eval_summary

router = APIRouter(prefix="/api/v1/evals", tags=["evals"])


@router.get("/summary", response_model=EvalSummaryResponse)
async def get_eval_summary():
    try:
        return build_eval_summary()
    except EvalReportParseError as exc:
        # Loud failure, not a silently wrong/placeholder number — a
        # transparency endpoint that quietly serves stale/fake data on
        # error would defeat its own purpose.
        raise HTTPException(status_code=500, detail=str(exc)) from exc
