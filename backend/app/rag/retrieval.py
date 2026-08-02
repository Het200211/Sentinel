"""High-level retrieval helpers over the vector store, used by RAG-backed
agent tools (Phase 6's `lookup_similar_past_incidents`, MITRE technique
lookups for the Triage Agent, and runbook lookups for the Report Writer /
recommended-actions flow).
"""
from __future__ import annotations

from typing import Any

from app.rag.vector_store import (
    INCIDENT_COLLECTION_NAME,
    MITRE_COLLECTION_NAME,
    RUNBOOK_COLLECTION_NAME,
    get_vector_store,
)


def query_mitre_techniques(query_text: str, n_results: int = 5) -> list[dict[str, Any]]:
    """Semantic search over the curated MITRE ATT&CK technique subset.

    Given free-text alert behavior (e.g. "encoded PowerShell command
    launched from Word"), returns the most relevant technique(s) even
    without an exact ID match.
    """
    store = get_vector_store()
    return store.query(MITRE_COLLECTION_NAME, query_text, n_results=n_results)


def query_runbooks(query_text: str, category: str | None = None, n_results: int = 2) -> list[dict[str, Any]]:
    """Semantic search over authored runbooks, optionally filtered to a
    specific alert category (exact match on the `category` metadata field).
    """
    store = get_vector_store()
    where = {"category": category} if category else None
    return store.query(RUNBOOK_COLLECTION_NAME, query_text, n_results=n_results, where=where)


def query_similar_incidents(query_text: str, n_results: int = 5) -> list[dict[str, Any]]:
    """Semantic search over previously closed/indexed incidents.

    Returns an empty list until incidents have been indexed via
    `index_incident()` (this happens as part of the incident-closing flow
    in later phases) — there's no seed data here, since "past incidents"
    only exist once the system has actually processed some.
    """
    store = get_vector_store()
    return store.query(INCIDENT_COLLECTION_NAME, query_text, n_results=n_results)


def index_incident(incident_id: str, summary_text: str, metadata: dict[str, Any]) -> None:
    """Add or update a closed incident's summary in the vector store so
    future alerts can retrieve it via `query_similar_incidents`.
    """
    store = get_vector_store()
    store.upsert(
        INCIDENT_COLLECTION_NAME,
        ids=[incident_id],
        documents=[summary_text],
        metadatas=[metadata],
    )
