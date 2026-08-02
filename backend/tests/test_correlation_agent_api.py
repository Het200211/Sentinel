"""API tests for the Correlation Agent endpoint (§7.3, §10.6)."""
import pytest


@pytest.mark.asyncio
async def test_correlate_alert_endpoint_groups_shared_host(client):
    create1 = await client.post(
        "/api/v1/alerts",
        json={
            "source": "test",
            "severity_raw": "malware_edr",
            "raw_payload": {"message": "test"},
            "event_time": "2026-07-20T10:00:00Z",
            "entities": {"ips": [], "hosts": ["api-corr-host"], "users": [], "hashes": []},
        },
    )
    other_alert_id = create1.json()["id"]

    create2 = await client.post(
        "/api/v1/alerts",
        json={
            "source": "test",
            "severity_raw": "data_exfiltration",
            "raw_payload": {"message": "test"},
            "event_time": "2026-07-20T10:10:00Z",
            "entities": {"ips": [], "hosts": ["api-corr-host"], "users": [], "hashes": []},
        },
    )
    anchor_id = create2.json()["id"]

    resp = await client.post(f"/api/v1/alerts/{anchor_id}/correlate")
    assert resp.status_code == 201
    body = resp.json()
    assert body["is_same_incident"] is True
    assert body["related_alert_ids"] == [other_alert_id]
    assert body["incident_id"]
    assert body["model_version"] == "mock"


@pytest.mark.asyncio
async def test_correlate_nonexistent_alert_returns_404(client):
    resp = await client.post("/api/v1/alerts/does-not-exist/correlate")
    assert resp.status_code == 404
