"""API tests for the Approval / Human Gate endpoint (§7.6, §10.7, §13.3).

Covers the specific things the user asked to see proven:
1. A malformed/crafted request trying to set an Approval directly to
   "approved"/"executed" (bypassing the normal recommend->pending flow)
   is rejected — proven by showing there is no endpoint that accepts a
   bare/direct decision write except `/decide`, and that `/decide` itself
   refuses anything but `{"approved", "rejected"}`.
2. Rejection requires mandatory justification (§7.6) — a rejection with
   empty/missing justification is itself rejected by validation (422).
3. An already-decided approval cannot be re-decided/overwritten via the
   API (409, not a silent 200 that clobbers the original decision).
"""
import pytest


async def _create_alert_and_recommend(client, category: str, host: str) -> tuple[str, str]:
    create = await client.post(
        "/api/v1/alerts",
        json={
            "source": "test",
            "severity_raw": category,
            "raw_payload": {"message": "test"},
            "event_time": "2026-09-10T10:00:00Z",
            "entities": {"ips": [], "hosts": [host], "users": [], "hashes": []},
        },
    )
    alert_id = create.json()["id"]
    rec = await client.post(f"/api/v1/alerts/{alert_id}/recommend")
    return alert_id, rec.json()["approval_id"]


@pytest.mark.asyncio
async def test_approve_happy_path(client):
    _, approval_id = await _create_alert_and_recommend(client, "malware_edr", "approve-host-1")

    resp = await client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        json={"decision": "approved", "approved_by": "analyst_jane"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"] == "approved"
    assert body["approved_by"] == "analyst_jane"
    assert body["decided_at"] is not None


@pytest.mark.asyncio
async def test_reject_with_justification_happy_path(client):
    _, approval_id = await _create_alert_and_recommend(client, "malware_edr", "reject-host-1")

    resp = await client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        json={
            "decision": "rejected",
            "approved_by": "analyst_jane",
            "justification": "Known scanner IP, confirmed benign.",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"] == "rejected"
    assert body["justification"] == "Known scanner IP, confirmed benign."


# --- Mandatory justification on rejection --------------------------------


@pytest.mark.asyncio
async def test_reject_without_justification_is_422(client):
    _, approval_id = await _create_alert_and_recommend(client, "malware_edr", "reject-host-2")

    resp = await client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        json={"decision": "rejected", "approved_by": "analyst_jane"},
    )
    assert resp.status_code == 422
    assert "justification" in resp.text.lower()

    # Confirm the approval is genuinely untouched — still pending, not
    # partially applied.
    get_resp = await client.get(f"/api/v1/approvals/{approval_id}")
    assert get_resp.json()["decision"] == "pending"


@pytest.mark.asyncio
async def test_reject_with_blank_justification_is_422(client):
    _, approval_id = await _create_alert_and_recommend(client, "malware_edr", "reject-host-3")

    resp = await client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        json={"decision": "rejected", "approved_by": "analyst_jane", "justification": "   "},
    )
    assert resp.status_code == 422


# --- Malformed / crafted bypass attempts ----------------------------------


@pytest.mark.asyncio
async def test_decision_value_other_than_approved_or_rejected_is_422(client):
    """A crafted request trying to set decision straight to something
    outside {approved, rejected} — e.g. back to "pending", or a made-up
    "executed" status — is rejected by the Literal type before it ever
    reaches application code."""
    _, approval_id = await _create_alert_and_recommend(client, "malware_edr", "bypass-host-1")

    for bad_decision in ("pending", "executed", "auto_approved", "APPROVED", ""):
        resp = await client.post(
            f"/api/v1/approvals/{approval_id}/decide",
            json={"decision": bad_decision, "approved_by": "attacker"},
        )
        assert resp.status_code == 422, f"decision={bad_decision!r} should have been rejected"

    # Confirm still pending after all these attempts.
    get_resp = await client.get(f"/api/v1/approvals/{approval_id}")
    assert get_resp.json()["decision"] == "pending"


@pytest.mark.asyncio
async def test_no_generic_patch_endpoint_exists_for_approvals(client):
    """There is no generic PATCH/PUT on /approvals/{id} (unlike incidents)
    that a crafted request could use to set `decision`/`approved_by`
    directly — the only mutating route is POST /decide."""
    _, approval_id = await _create_alert_and_recommend(client, "malware_edr", "bypass-host-2")

    patch_resp = await client.patch(
        f"/api/v1/approvals/{approval_id}", json={"decision": "approved", "approved_by": "attacker"}
    )
    assert patch_resp.status_code in (404, 405)

    put_resp = await client.put(
        f"/api/v1/approvals/{approval_id}", json={"decision": "approved", "approved_by": "attacker"}
    )
    assert put_resp.status_code in (404, 405)


@pytest.mark.asyncio
async def test_cannot_set_approved_by_to_blank_string(client):
    _, approval_id = await _create_alert_and_recommend(client, "malware_edr", "bypass-host-3")

    resp = await client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        json={"decision": "approved", "approved_by": "   "},
    )
    assert resp.status_code == 422


# --- No overwrite of an already-decided approval --------------------------


@pytest.mark.asyncio
async def test_deciding_an_already_decided_approval_returns_409_not_silently_overwritten(client):
    _, approval_id = await _create_alert_and_recommend(client, "malware_edr", "double-decide-host")

    first = await client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        json={"decision": "approved", "approved_by": "analyst_jane"},
    )
    assert first.status_code == 200

    second = await client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        json={
            "decision": "rejected",
            "approved_by": "attacker",
            "justification": "trying to flip it",
        },
    )
    assert second.status_code == 409

    # Confirm original decision is untouched.
    get_resp = await client.get(f"/api/v1/approvals/{approval_id}")
    body = get_resp.json()
    assert body["decision"] == "approved"
    assert body["approved_by"] == "analyst_jane"


@pytest.mark.asyncio
async def test_decide_nonexistent_approval_returns_404(client):
    resp = await client.post(
        "/api/v1/approvals/does-not-exist/decide",
        json={"decision": "approved", "approved_by": "analyst_jane"},
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_list_approvals_filter_by_status(client):
    _, approval_id = await _create_alert_and_recommend(client, "malware_edr", "list-filter-host")

    pending_list = await client.get("/api/v1/approvals?status=pending")
    assert pending_list.status_code == 200
    assert any(a["id"] == approval_id for a in pending_list.json())

    await client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        json={"decision": "approved", "approved_by": "analyst_jane"},
    )

    pending_list_after = await client.get("/api/v1/approvals?status=pending")
    assert all(a["id"] != approval_id for a in pending_list_after.json())

    approved_list = await client.get("/api/v1/approvals?status=approved")
    assert any(a["id"] == approval_id for a in approved_list.json())
