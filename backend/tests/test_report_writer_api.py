"""API tests for the Report Writer Agent endpoint (§7.4, §10.6)."""
import pytest


@pytest.mark.asyncio
async def test_write_report_endpoint(client):
    create = await client.post(
        "/api/v1/alerts",
        json={
            "source": "test",
            "severity_raw": "brute_force",
            "raw_payload": {"message": "test"},
            "event_time": "2026-09-01T10:00:00Z",
            "entities": {"ips": ["203.0.113.77"], "hosts": [], "users": [], "hashes": []},
        },
    )
    alert_id = create.json()["id"]

    resp = await client.post(f"/api/v1/alerts/{alert_id}/write-report")
    assert resp.status_code == 201
    body = resp.json()
    assert body["analyst_notes"] == ""
    assert any(c["value"] == "203.0.113.77" for c in body["indicators_of_compromise"])
    assert body["model_version"] == "mock"


@pytest.mark.asyncio
async def test_write_report_nonexistent_alert_returns_404(client):
    resp = await client.post("/api/v1/alerts/does-not-exist/write-report")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_run_pipeline_includes_report_section(client):
    create = await client.post(
        "/api/v1/alerts",
        json={
            "source": "test",
            "severity_raw": "brute_force",
            "raw_payload": {"message": "test"},
            "event_time": "2026-09-01T11:00:00Z",
            "entities": {"ips": ["203.0.113.88"], "hosts": [], "users": [], "hashes": []},
        },
    )
    alert_id = create.json()["id"]

    resp = await client.post(f"/api/v1/alerts/{alert_id}/run-pipeline")
    assert resp.status_code == 201
    body = resp.json()
    assert "report_agent_run_id" in body
    assert any(c["value"] == "203.0.113.88" for c in body["indicators_of_compromise"])
