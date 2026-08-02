"""CRUD API tests for Incidents (§10.2), including linking alerts to an
incident (the many-alerts-to-one-incident relationship from §4)."""
import pytest


@pytest.mark.asyncio
async def test_create_and_get_incident(client):
    resp = await client.post(
        "/api/v1/incidents",
        json={"severity": "high", "status": "new", "assigned_analyst": None},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["severity"] == "high"
    incident_id = body["id"]

    get_resp = await client.get(f"/api/v1/incidents/{incident_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == incident_id


@pytest.mark.asyncio
async def test_create_incident_links_alerts(client):
    alert_resp = await client.post(
        "/api/v1/alerts",
        json={
            "source": "synthetic_generator",
            "raw_payload": {"event": "exfil"},
            "event_time": "2026-07-08T14:00:00Z",
        },
    )
    alert_id = alert_resp.json()["id"]

    incident_resp = await client.post(
        "/api/v1/incidents",
        json={"severity": "critical", "alert_ids": [alert_id]},
    )
    assert incident_resp.status_code == 201
    incident_id = incident_resp.json()["id"]

    updated_alert = await client.get(f"/api/v1/alerts/{alert_id}")
    assert updated_alert.json()["incident_id"] == incident_id


@pytest.mark.asyncio
async def test_update_incident_status(client):
    create_resp = await client.post("/api/v1/incidents", json={})
    incident_id = create_resp.json()["id"]

    patch_resp = await client.patch(
        f"/api/v1/incidents/{incident_id}", json={"status": "investigating"}
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "investigating"


@pytest.mark.asyncio
async def test_get_nonexistent_incident_returns_404(client):
    resp = await client.get("/api/v1/incidents/does-not-exist")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_delete_incident(client):
    create_resp = await client.post("/api/v1/incidents", json={})
    incident_id = create_resp.json()["id"]

    del_resp = await client.delete(f"/api/v1/incidents/{incident_id}")
    assert del_resp.status_code == 204

    get_resp = await client.get(f"/api/v1/incidents/{incident_id}")
    assert get_resp.status_code == 404
