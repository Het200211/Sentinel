"""API tests for the ingestion webhook and generator-run endpoint (§10.3)."""
import pytest


@pytest.mark.asyncio
async def test_ingest_elastic_ecs_payload(client):
    resp = await client.post(
        "/api/v1/alerts/ingest",
        json={
            "source_format": "elastic_ecs",
            "payload": {
                "@timestamp": "2026-07-08T09:00:00+00:00",
                "event": {"category": ["network"]},
                "source": {"ip": "203.0.113.20"},
                "host": {"name": "vpn-gateway"},
                "sentinel": {"category": "suspicious_outbound"},
            },
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["source"] == "elastic_ecs"
    assert "203.0.113.20" in body["entities"]["ips"]
    assert body["mitre_technique_guess"] == ["T1071"]


@pytest.mark.asyncio
async def test_ingest_splunk_cim_payload(client):
    resp = await client.post(
        "/api/v1/alerts/ingest",
        json={
            "source_format": "splunk_cim",
            "payload": {"user": "kchen", "dest_host": "finance-ws-14", "severity": "critical"},
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["source"] == "splunk_cim"
    assert body["entities"]["users"] == ["kchen"]
    assert body["severity_raw"] == "critical"


@pytest.mark.asyncio
async def test_ingest_arbitrary_unknown_format_falls_back_to_generic(client):
    resp = await client.post(
        "/api/v1/alerts/ingest",
        json={
            "source_format": "some_custom_edr_vendor",
            "payload": {"hostname": "unknown-box", "username": "svc_account"},
        },
    )
    assert resp.status_code == 201
    assert resp.json()["source"] == "generic"


@pytest.mark.asyncio
async def test_ingest_rejects_empty_payload(client):
    resp = await client.post("/api/v1/alerts/ingest", json={"source_format": "generic", "payload": {}})
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_ingest_default_format_is_generic(client):
    resp = await client.post("/api/v1/alerts/ingest", json={"payload": {"host": "x"}})
    assert resp.status_code == 201
    assert resp.json()["source"] == "generic"


@pytest.mark.asyncio
async def test_list_supported_formats(client):
    resp = await client.get("/api/v1/alerts/ingest/formats")
    assert resp.status_code == 200
    formats = resp.json()["formats"]
    assert "elastic_ecs" in formats
    assert "splunk_cim" in formats
    assert "generic" in formats


@pytest.mark.asyncio
async def test_generator_run_creates_alerts(client):
    resp = await client.post("/api/v1/generator/run", params={"count": 5})
    assert resp.status_code == 201
    body = resp.json()
    assert len(body) == 5
    for alert in body:
        assert alert["source"] == "synthetic_generator"
        assert alert["status"] == "new"


@pytest.mark.asyncio
async def test_generator_run_specific_category(client):
    resp = await client.post(
        "/api/v1/generator/run", params={"count": 3, "category": "phishing_reported"}
    )
    assert resp.status_code == 201
    body = resp.json()
    assert len(body) == 3
    for alert in body:
        assert "email" in alert["raw_payload"]


@pytest.mark.asyncio
async def test_generator_run_rejects_invalid_category(client):
    resp = await client.post("/api/v1/generator/run", params={"count": 3, "category": "not_a_real_category"})
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_generator_run_rejects_out_of_range_count(client):
    resp = await client.post("/api/v1/generator/run", params={"count": 0})
    assert resp.status_code == 400
    resp2 = await client.post("/api/v1/generator/run", params={"count": 10000})
    assert resp2.status_code == 400


@pytest.mark.asyncio
async def test_generator_run_alerts_are_retrievable_via_alerts_api(client):
    run_resp = await client.post("/api/v1/generator/run", params={"count": 2})
    alert_id = run_resp.json()[0]["id"]
    get_resp = await client.get(f"/api/v1/alerts/{alert_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == alert_id


@pytest.mark.asyncio
async def test_generator_list_categories(client):
    resp = await client.get("/api/v1/generator/categories")
    assert resp.status_code == 200
    categories = resp.json()["categories"]
    assert "brute_force" in categories
    assert "phishing_reported" in categories
