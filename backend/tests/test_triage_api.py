"""API tests for the triage endpoint (§7.1, §10.6)."""
import pytest


@pytest.mark.asyncio
async def test_triage_alert_endpoint(client):
    create_resp = await client.post(
        "/api/v1/alerts",
        json={
            "source": "test",
            "severity_raw": "malware_edr",
            "raw_payload": {"message": "test"},
            "event_time": "2026-07-09T08:00:00Z",
            "entities": {"ips": [], "hosts": ["web-01"], "users": [], "hashes": []},
        },
    )
    assert create_resp.status_code == 201
    alert_id = create_resp.json()["id"]

    resp = await client.post(f"/api/v1/alerts/{alert_id}/triage")
    assert resp.status_code == 201
    body = resp.json()
    assert body["severity"] == "critical"
    assert body["model_version"] == "mock"
    assert body["agent_run_id"]

    # Alert status should be updated to reflect triage completion.
    get_resp = await client.get(f"/api/v1/alerts/{alert_id}")
    assert get_resp.json()["status"] == "triaged"


@pytest.mark.asyncio
async def test_triage_nonexistent_alert_returns_404(client):
    resp = await client.post("/api/v1/alerts/does-not-exist/triage")
    assert resp.status_code == 404
