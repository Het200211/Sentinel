"""RAG query API (§5, §10.5) — dev-convenience endpoints to exercise the
vector store directly, ahead of Phase 6 wiring these up as agent tools
(`lookup_similar_past_incidents`, MITRE technique lookup, runbook lookup).
"""
from fastapi import APIRouter
from pydantic import BaseModel

from app.rag.retrieval import (
    query_mitre_techniques,
    query_runbooks,
    query_similar_incidents,
)

router = APIRouter(prefix="/api/v1/rag", tags=["rag"])


class RagQueryRequest(BaseModel):
    query: str
    n_results: int = 5


class RagQueryResult(BaseModel):
    id: str
    document: str
    metadata: dict
    distance: float


@router.post("/mitre/query", response_model=list[RagQueryResult])
async def query_mitre(payload: RagQueryRequest):
    return query_mitre_techniques(payload.query, n_results=payload.n_results)


class RunbookQueryRequest(RagQueryRequest):
    category: str | None = None


@router.post("/runbooks/query", response_model=list[RagQueryResult])
async def query_runbook(payload: RunbookQueryRequest):
    return query_runbooks(
        payload.query, category=payload.category, n_results=payload.n_results
    )


@router.post("/incidents/query", response_model=list[RagQueryResult])
async def query_incidents(payload: RagQueryRequest):
    return query_similar_incidents(payload.query, n_results=payload.n_results)
