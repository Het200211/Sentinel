"""API tests for the enrichment endpoint (§10.4)."""
import pytest


@pytest.mark.asyncio
async def test_enrich_alert_endpoint_with_hash(client):
    create_resp = await client.post(
        "/api/v1/alerts",
        json={
            "source": "test",
            "raw_payload": {},
            "event_time": "2026-07-09T08:00:00Z",
            "entities": {"ips": [], "hosts": [], "users": [], "hashes": ["f" * 64]},
        },
    )
    alert_id = create_resp.json()["id"]

    enrich_resp = await client.post(f"/api/v1/alerts/{alert_id}/enrich")
    assert enrich_resp.status_code == 201
    results = enrich_resp.json()
    assert len(results) == 1
    assert results[0]["source"] == "virustotal"
    assert results[0]["raw_response"]["mock"] is True


@pytest.mark.asyncio
async def test_enrich_alert_endpoint_with_ip(client):
    create_resp = await client.post(
        "/api/v1/alerts",
        json={
            "source": "test",
            "raw_payload": {},
            "event_time": "2026-07-09T08:05:00Z",
            "entities": {"ips": ["203.0.113.60"], "hosts": [], "users": [], "hashes": []},
        },
    )
    alert_id = create_resp.json()["id"]

    enrich_resp = await client.post(f"/api/v1/alerts/{alert_id}/enrich")
    assert enrich_resp.status_code == 201
    sources = {r["source"] for r in enrich_resp.json()}
    assert sources == {"abuseipdb", "otx", "geoip"}


@pytest.mark.asyncio
async def test_enrich_alert_endpoint_with_no_entities_returns_empty(client):
    create_resp = await client.post(
        "/api/v1/alerts",
        json={"source": "test", "raw_payload": {}, "event_time": "2026-07-09T08:10:00Z"},
    )
    alert_id = create_resp.json()["id"]

    enrich_resp = await client.post(f"/api/v1/alerts/{alert_id}/enrich")
    assert enrich_resp.status_code == 201
    assert enrich_resp.json() == []


@pytest.mark.asyncio
async def test_enrich_nonexistent_alert_returns_404(client):
    resp = await client.post("/api/v1/alerts/does-not-exist/enrich")
    assert resp.status_code == 404
