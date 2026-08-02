"""CRUD API tests for Alerts (§10.2)."""
import pytest


@pytest.mark.asyncio
async def test_create_and_get_alert(client):
    payload = {
        "source": "synthetic_generator",
        "raw_payload": {"event": "failed_login", "count": 5},
        "event_time": "2026-07-08T10:00:00Z",
        "severity_raw": "medium",
        "entities": {"ips": ["203.0.113.5"], "hosts": ["web-01"], "users": ["jdoe"], "hashes": []},
        "mitre_technique_guess": ["T1110"],
    }
    resp = await client.post("/api/v1/alerts", json=payload)
    assert resp.status_code == 201
    body = resp.json()
    assert body["source"] == "synthetic_generator"
    assert body["status"] == "new"
    assert body["entities"]["ips"] == ["203.0.113.5"]
    alert_id = body["id"]

    get_resp = await client.get(f"/api/v1/alerts/{alert_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == alert_id


@pytest.mark.asyncio
async def test_list_alerts(client):
    payload = {
        "source": "synthetic_generator",
        "raw_payload": {"event": "outbound_conn"},
        "event_time": "2026-07-08T11:00:00Z",
    }
    await client.post("/api/v1/alerts", json=payload)
    resp = await client.get("/api/v1/alerts")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)
    assert len(resp.json()) >= 1


@pytest.mark.asyncio
async def test_update_alert_status(client):
    payload = {
        "source": "synthetic_generator",
        "raw_payload": {"event": "malware"},
        "event_time": "2026-07-08T12:00:00Z",
    }
    create_resp = await client.post("/api/v1/alerts", json=payload)
    alert_id = create_resp.json()["id"]

    patch_resp = await client.patch(f"/api/v1/alerts/{alert_id}", json={"status": "triaged"})
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "triaged"


@pytest.mark.asyncio
async def test_get_nonexistent_alert_returns_404(client):
    resp = await client.get("/api/v1/alerts/does-not-exist")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_delete_alert(client):
    payload = {
        "source": "synthetic_generator",
        "raw_payload": {"event": "privesc"},
        "event_time": "2026-07-08T13:00:00Z",
    }
    create_resp = await client.post("/api/v1/alerts", json=payload)
    alert_id = create_resp.json()["id"]

    del_resp = await client.delete(f"/api/v1/alerts/{alert_id}")
    assert del_resp.status_code == 204

    get_resp = await client.get(f"/api/v1/alerts/{alert_id}")
    assert get_resp.status_code == 404
