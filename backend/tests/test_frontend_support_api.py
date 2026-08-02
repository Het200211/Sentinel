"""Tests for Phase 9 frontend-support endpoints (§9, §10.9): incident
alerts/agent-runs/report/export aggregation views and dashboard stats.
All exercised via the mock LLM path (§12, conftest.py forces placeholder
keys for the whole suite) — no real API calls.
"""
import pytest


async def _run_pipeline_alert(client, category: str, host: str) -> tuple[str, dict]:
    create = await client.post(
        "/api/v1/alerts",
        json={
            "source": "test",
            "severity_raw": category,
            "raw_payload": {"message": f"test alert for {category}"},
            "event_time": "2026-09-06T10:00:00Z",
            "entities": {"ips": ["203.0.113.50"], "hosts": [host], "users": [], "hashes": []},
        },
    )
    alert_id = create.json()["id"]
    resp = await client.post(f"/api/v1/alerts/{alert_id}/run-pipeline")
    assert resp.status_code == 201
    return alert_id, resp.json()


@pytest.mark.asyncio
async def test_incident_alerts_and_agent_runs_endpoints(client):
    alert_id, pipeline_body = await _run_pipeline_alert(client, "malware_edr", "trace-viewer-host")
    incident_id = pipeline_body["incident_id"]
    assert incident_id

    alerts_resp = await client.get(f"/api/v1/incidents/{incident_id}/alerts")
    assert alerts_resp.status_code == 200
    alert_ids = [a["id"] for a in alerts_resp.json()]
    assert alert_id in alert_ids

    runs_resp = await client.get(f"/api/v1/incidents/{incident_id}/agent-runs")
    assert runs_resp.status_code == 200
    runs = runs_resp.json()
    agent_names = [r["agent_name"] for r in runs]
    # Triage and Report Writer always run; this must show the full,
    # ordered "glass box" trace, not just the recommendation run (the
    # only one with a direct incident_id FK).
    assert "triage" in agent_names
    assert "report_writer" in agent_names
    assert "recommendation" in agent_names
    assert agent_names.index("triage") < agent_names.index("report_writer")
    for run in runs:
        assert run["output"]
        assert "input_snapshot" in run


@pytest.mark.asyncio
async def test_incident_report_and_export_endpoints(client):
    _, pipeline_body = await _run_pipeline_alert(client, "data_exfiltration", "export-test-host")
    incident_id = pipeline_body["incident_id"]

    report_resp = await client.get(f"/api/v1/incidents/{incident_id}/report")
    assert report_resp.status_code == 200
    report = report_resp.json()
    assert report["executive_summary"]
    assert "agent_run_id" in report

    md_resp = await client.get(f"/api/v1/incidents/{incident_id}/export", params={"format": "markdown"})
    assert md_resp.status_code == 200
    assert md_resp.headers["content-type"].startswith("text/markdown")
    assert "# Incident Report" in md_resp.text
    assert report["executive_summary"] in md_resp.text

    pdf_resp = await client.get(f"/api/v1/incidents/{incident_id}/export", params={"format": "pdf"})
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content[:4] == b"%PDF"

    bad_resp = await client.get(f"/api/v1/incidents/{incident_id}/export", params={"format": "docx"})
    assert bad_resp.status_code == 400


@pytest.mark.asyncio
async def test_incident_extras_404_for_unknown_incident(client):
    for path in ["alerts", "agent-runs", "report"]:
        resp = await client.get(f"/api/v1/incidents/does-not-exist/{path}")
        assert resp.status_code == 404


@pytest.mark.asyncio
async def test_dashboard_stats_reflects_pipeline_runs(client):
    await _run_pipeline_alert(client, "brute_force", "dashboard-host-1")
    await _run_pipeline_alert(client, "phishing_reported", "dashboard-host-2")

    resp = await client.get("/api/v1/dashboard/stats")
    assert resp.status_code == 200
    stats = resp.json()
    assert stats["total_alerts"] >= 2
    assert isinstance(stats["severity_distribution"], dict)
    assert sum(stats["severity_distribution"].values()) >= 2
    assert stats["false_positive_rate"] is not None
    assert 0.0 <= stats["false_positive_rate"] <= 1.0
    assert stats["mean_time_to_triage_seconds"] is not None
    assert stats["mean_time_to_triage_seconds"] >= 0
    # NOTE: the session-scoped test DB is shared across the whole test
    # file/suite, so a freshly-created host with count=1 may not make the
    # top-10 cut once other tests' alerts are counted too. Assert the
    # shape/sanity of the aggregation rather than a specific host's rank.
    assert len(stats["top_attacked_assets"]) <= 10
    assert all(a["count"] >= 1 for a in stats["top_attacked_assets"])


@pytest.mark.asyncio
async def test_approvals_list_filters_by_incident_id(client):
    _, pipeline_body = await _run_pipeline_alert(client, "malware_edr", "approval-filter-host")
    incident_id = pipeline_body["incident_id"]
    approval_id = pipeline_body["approval_id"]

    resp = await client.get("/api/v1/approvals", params={"incident_id": incident_id})
    assert resp.status_code == 200
    approvals = resp.json()
    assert any(a["id"] == approval_id for a in approvals)
    assert all(a["incident_id"] == incident_id for a in approvals)


@pytest.mark.asyncio
async def test_alerts_ws_broadcasts_on_generator_run(client):
    """Uses Starlette's sync TestClient for the WebSocket half (httpx's
    AsyncClient has no websocket support) while reusing the async
    `client` fixture's app/DB wiring for the HTTP half that triggers the
    broadcast."""
    from starlette.testclient import TestClient

    from app.main import app

    with TestClient(app).websocket_connect("/ws/alerts") as ws:
        resp = await client.post("/api/v1/generator/run", params={"count": 1})
        assert resp.status_code == 201
        created_alert_id = resp.json()[0]["id"]

        event = ws.receive_json()
        assert event["type"] == "alert.created"
        assert event["alert"]["id"] == created_alert_id
