"""Tests for the Chroma vector store adapter and MITRE/runbook ingestion
(§5, §10.5).
"""
import pytest

from app.rag.ingest import ingest_mitre_attack, ingest_runbooks
from app.rag.retrieval import (
    query_mitre_techniques,
    query_runbooks,
    query_similar_incidents,
    index_incident,
)
from app.rag.vector_store import get_vector_store, MITRE_COLLECTION_NAME, RUNBOOK_COLLECTION_NAME


@pytest.fixture(scope="module", autouse=True)
def _ingest_once():
    """Ingest MITRE + runbooks once for this test module — ingestion is
    idempotent (upsert), so running it in other test modules too is safe.
    """
    ingest_mitre_attack()
    ingest_runbooks()


def test_mitre_ingestion_populates_collection():
    store = get_vector_store()
    count = store.count(MITRE_COLLECTION_NAME)
    assert count >= 30  # curated subset, ~39 techniques


def test_runbook_ingestion_populates_collection():
    store = get_vector_store()
    count = store.count(RUNBOOK_COLLECTION_NAME)
    assert count == 6  # one per synthetic alert category


def test_query_mitre_techniques_semantic_match():
    # Free-text description, not an exact ID, should still surface T1110.
    results = query_mitre_techniques("attacker guessing many passwords against one account")
    assert len(results) > 0
    ids = [r["metadata"]["technique_id"] for r in results]
    assert "T1110" in ids or "T1110.001" in ids


def test_query_mitre_techniques_respects_n_results():
    results = query_mitre_techniques("suspicious network activity", n_results=3)
    assert len(results) <= 3


def test_query_runbooks_returns_relevant_runbook():
    results = query_runbooks("email phishing user reported suspicious link")
    assert len(results) > 0
    categories = [r["metadata"]["category"] for r in results]
    assert "phishing_reported" in categories


def test_query_runbooks_category_filter():
    results = query_runbooks("incident response steps", category="brute_force")
    assert len(results) > 0
    for r in results:
        assert r["metadata"]["category"] == "brute_force"


def test_query_similar_incidents_returns_valid_shape_before_relevant_indexing():
    # Note: the incidents collection is shared across the whole test
    # session (same Chroma persist dir), so other test modules (e.g.
    # test_agents_tools.py) may have indexed unrelated incidents by the
    # time this runs. Just assert a well-formed, non-matching result for
    # a query with no semantic overlap with anything we've indexed.
    results = query_similar_incidents("zzz_unindexed_incident_query_zzz")
    assert isinstance(results, list)


def test_index_and_query_incident_roundtrip():
    index_incident(
        incident_id="test-incident-1",
        summary_text="Compromised host beaconing to malicious C2 infrastructure, contained via network isolation.",
        metadata={"category": "suspicious_outbound", "severity": "high"},
    )
    results = query_similar_incidents("host beaconing to command and control server")
    assert len(results) > 0
    assert any(r["id"] == "test-incident-1" for r in results)


def test_mitre_ingest_raises_if_subset_file_missing(tmp_path, monkeypatch):
    import app.rag.ingest as ingest_module

    monkeypatch.setattr(ingest_module, "MITRE_SUBSET_PATH", tmp_path / "missing.json")
    with pytest.raises(FileNotFoundError):
        ingest_mitre_attack()
