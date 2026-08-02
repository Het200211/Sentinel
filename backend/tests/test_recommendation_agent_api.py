"""API tests for the Recommendation Agent endpoint (§7.5, §10.6)."""
import pytest


@pytest.mark.asyncio
async def test_recommend_action_endpoint(client):
    create = await client.post(
        "/api/v1/alerts",
        json={
            "source": "test",
            "severity_raw": "malware_edr",
            "raw_payload": {"message": "test"},
            "event_time": "2026-09-05T10:00:00Z",
            "entities": {"ips": [], "hosts": ["api-rec-host"], "users": [], "hashes": []},
        },
    )
    alert_id = create.json()["id"]

    resp = await client.post(f"/api/v1/alerts/{alert_id}/recommend")
    assert resp.status_code == 201
    body = resp.json()
    assert body["recommended_action"] == "isolate_host"
    assert body["approval_decision"] == "pending"
    assert body["incident_id"]
    assert body["model_version"] == "mock"


@pytest.mark.asyncio
async def test_recommend_nonexistent_alert_returns_404(client):
    resp = await client.post("/api/v1/alerts/does-not-exist/recommend")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_run_pipeline_includes_recommendation_and_pending_approval(client):
    create = await client.post(
        "/api/v1/alerts",
        json={
            "source": "test",
            "severity_raw": "brute_force",
            "raw_payload": {"message": "test"},
            "event_time": "2026-09-05T11:00:00Z",
            "entities": {"ips": ["203.0.113.201"], "hosts": [], "users": [], "hashes": []},
        },
    )
    alert_id = create.json()["id"]

    resp = await client.post(f"/api/v1/alerts/{alert_id}/run-pipeline")
    assert resp.status_code == 201
    body = resp.json()
    assert body["recommended_action"] == "force_password_reset"
    assert body["approval_decision"] == "pending"
    assert "approval_id" in body
