"""API tests for the Enrichment Agent endpoint and the full pipeline
endpoint (§7.2, §10.6)."""
import pytest


@pytest.mark.asyncio
async def test_enrich_alert_endpoint_with_ip_entity(client):
    create_resp = await client.post(
        "/api/v1/alerts",
        json={
            "source": "test",
            "severity_raw": "suspicious_outbound",
            "raw_payload": {"message": "test"},
            "event_time": "2026-07-09T08:00:00Z",
            "entities": {"ips": ["203.0.113.99"], "hosts": [], "users": [], "hashes": []},
        },
    )
    assert create_resp.status_code == 201
    alert_id = create_resp.json()["id"]

    resp = await client.post(f"/api/v1/alerts/{alert_id}/agent-enrich")
    assert resp.status_code == 201
    body = resp.json()
    assert body["model_version"] == "mock"
    assert body["agent_run_id"]
    assert len(body["indicators"]) == 1
    assert body["indicators"][0]["indicator"] == "203.0.113.99"


@pytest.mark.asyncio
async def test_enrich_nonexistent_alert_returns_404(client):
    resp = await client.post("/api/v1/alerts/does-not-exist/agent-enrich")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_run_pipeline_runs_triage_then_enrichment(client):
    create_resp = await client.post(
        "/api/v1/alerts",
        json={
            "source": "test",
            "severity_raw": "malware_edr",
            "raw_payload": {"message": "test"},
            "event_time": "2026-07-09T08:00:00Z",
            "entities": {"ips": [], "hosts": ["web-01"], "users": [], "hashes": ["d41d8cd98f00b204e9800998ecf8427e"]},
        },
    )
    assert create_resp.status_code == 201
    alert_id = create_resp.json()["id"]

    resp = await client.post(f"/api/v1/alerts/{alert_id}/run-pipeline")
    assert resp.status_code == 201
    body = resp.json()
    assert body["severity"] == "critical"
    assert body["triage_agent_run_id"]
    assert body["enrichment_skipped"] is False
    assert body["enrichment_agent_run_id"]
    assert len(body["indicators"]) == 1
    assert body["indicators"][0]["indicator_type"] == "hash"


@pytest.mark.asyncio
async def test_run_pipeline_nonexistent_alert_returns_404(client):
    resp = await client.post("/api/v1/alerts/does-not-exist/run-pipeline")
    assert resp.status_code == 404
