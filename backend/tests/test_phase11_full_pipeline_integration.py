"""Phase 11 (§10.11) full-stack integration test — pytest version.

Same continuous ingest -> pipeline -> Human Gate -> simulated-execution
flow as `scripts/integration_test_full_pipeline.py`, but run in-process
against the app's own ASGI transport (via the shared `client` fixture in
conftest.py) so it's part of the regular `pytest` suite / CI and always
runs in mock mode (§12) — no live server or network needed. The standalone
script is for verifying a *deployed* instance (or the Docker Compose
stack, in an environment with registry access); this test is for
verifying the wiring never regresses.
"""
import pytest


@pytest.mark.asyncio
async def test_full_pipeline_ingest_to_simulated_execution(client):
    # 1. ingest
    resp = await client.post("/api/v1/alerts/ingest", json={
        "source_format": "generic",
        "payload": {
            "title": "Integration test alert — encoded PowerShell",
            "description": (
                "EDR detected powershell.exe -enc <base64> spawned by winword.exe on "
                "host CORP-FIN-042, followed by an outbound connection to "
                "185.220.101.7 on port 443."
            ),
            "severity": "high",
            "source_system": "edr-integration-test",
            "entities": {"hostname": "CORP-FIN-042", "ip_addresses": ["185.220.101.7"]},
        },
    })
    assert resp.status_code == 201, resp.text
    alert_id = resp.json()["id"]

    # 2. run the full agent graph
    resp = await client.post(f"/api/v1/alerts/{alert_id}/run-pipeline")
    assert resp.status_code == 201, resp.text
    pipeline = resp.json()
    for field in ("severity", "executive_summary", "recommended_action",
                  "approval_id", "approval_decision"):
        assert pipeline.get(field), f"missing/empty {field}: {pipeline}"
    assert pipeline["approval_decision"] == "pending"
    approval_id = pipeline["approval_id"]
    incident_id = pipeline.get("incident_id")

    # 3. glass-box trace is queryable
    if incident_id:
        resp = await client.get(f"/api/v1/incidents/{incident_id}/agent-runs")
        assert resp.status_code == 200, resp.text
        assert len(resp.json()) >= 4
        resp = await client.get(f"/api/v1/incidents/{incident_id}/report")
        assert resp.status_code == 200, resp.text

    # 4. adversarial: cannot set decision to anything but approved/rejected
    resp = await client.post(f"/api/v1/approvals/{approval_id}/decide",
                              json={"decision": "executed", "approved_by": "attacker"})
    assert resp.status_code == 422, resp.text

    # 5. adversarial: rejection requires justification
    resp = await client.post(f"/api/v1/approvals/{approval_id}/decide",
                              json={"decision": "rejected", "approved_by": "tester"})
    assert resp.status_code == 422, resp.text

    # 6. real approval through the Human Gate
    resp = await client.post(f"/api/v1/approvals/{approval_id}/decide",
                              json={"decision": "approved", "approved_by": "test-analyst"})
    assert resp.status_code == 200, resp.text
    approval = resp.json()
    assert approval["decision"] == "approved"
    assert approval["approved_by"] == "test-analyst"

    # 7. cannot decide twice
    resp = await client.post(f"/api/v1/approvals/{approval_id}/decide",
                              json={"decision": "rejected", "approved_by": "someone-else",
                                    "justification": "trying to flip a decided approval"})
    assert resp.status_code == 409, resp.text

    # 8. simulated execution never performs a real action and is labeled
    from app.agents.recommendation_agent import simulate_execution
    from app.models.approval import Approval

    # Re-fetch the Approval ORM object the way the CLI script does, via a
    # fresh session bound to the same (test) engine the app is using.
    from app.core.db import AsyncSessionLocal
    async with AsyncSessionLocal() as session:
        approval_obj = await session.get(Approval, approval_id)
        assert approval_obj is not None
        result = simulate_execution(approval_obj)
    assert result["simulated"] is True
    assert result["approval_id"] == approval_id
