"""API tests for the RAG query endpoints (§10.5)."""
import pytest

from app.rag.ingest import ingest_mitre_attack, ingest_runbooks


@pytest.fixture(scope="module", autouse=True)
def _ingest_once():
    ingest_mitre_attack()
    ingest_runbooks()


@pytest.mark.asyncio
async def test_rag_mitre_query_endpoint(client):
    resp = await client.post(
        "/api/v1/rag/mitre/query",
        json={"query": "large outbound data transfer off hours", "n_results": 5},
    )
    assert resp.status_code == 200
    results = resp.json()
    assert len(results) > 0
    ids = [r["metadata"]["technique_id"] for r in results]
    assert "T1041" in ids


@pytest.mark.asyncio
async def test_rag_runbook_query_endpoint(client):
    resp = await client.post(
        "/api/v1/rag/runbooks/query",
        json={"query": "account added to Domain Admins group", "n_results": 3},
    )
    assert resp.status_code == 200
    results = resp.json()
    assert len(results) > 0
    categories = [r["metadata"]["category"] for r in results]
    assert "privilege_escalation" in categories


@pytest.mark.asyncio
async def test_rag_runbook_query_endpoint_with_category_filter(client):
    resp = await client.post(
        "/api/v1/rag/runbooks/query",
        json={"query": "steps", "category": "malware_edr", "n_results": 2},
    )
    assert resp.status_code == 200
    results = resp.json()
    for r in results:
        assert r["metadata"]["category"] == "malware_edr"


@pytest.mark.asyncio
async def test_rag_incidents_query_endpoint_returns_valid_shape(client):
    # Note: the incidents collection is shared across test modules (same
    # Chroma persist dir for the whole test session), so we can't assert
    # emptiness here — test_rag_vector_store.py indexes a sample incident.
    # Just assert the endpoint responds with a well-formed list.
    resp = await client.post(
        "/api/v1/rag/incidents/query",
        json={"query": "zzz_unrelated_api_test_query_zzz", "n_results": 5},
    )
    assert resp.status_code == 200
    results = resp.json()
    assert isinstance(results, list)
    for r in results:
        assert {"id", "document", "metadata", "distance"} <= r.keys()
