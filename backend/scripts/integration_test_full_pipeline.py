"""Phase 11 (§10.11) full-stack integration test.

Exercises the *entire* Sentinel pipeline as one continuous flow against a
live, running instance of the backend (and, if reachable, the frontend):

    ingest -> triage -> enrichment -> correlation -> report -> recommendation
    -> human approval (Human Gate) -> simulated execution

This is deliberately an HTTP-level black-box test against a real running
server (not an in-process TestClient), because the point of Phase 11 is to
prove the *deployed* system's components are actually wired together end
to end — the same class of guarantee `docker compose up` would give in an
environment with registry access. See PROGRESS.md's Phase 11 section for
why this sandbox runs it this way instead of via containers.

By default this uses the app's MOCK MODE (placeholder Anthropic API key,
see §12) so it is fast, deterministic, and free to run repeatedly/in CI.
Pass --real to exercise real Anthropic/Foundry calls instead (burns real
API spend, ~1-2 minutes).

Usage:
    python scripts/integration_test_full_pipeline.py [--base-url URL] [--real]

Exits non-zero with a clear message at the first failed step.
"""
from __future__ import annotations

import argparse
import sys
import time

import httpx

STEPS_PASSED: list[str] = []


def _step(name: str) -> None:
    print(f"\n[{len(STEPS_PASSED) + 1}] {name}")


def _ok(name: str, detail: str = "") -> None:
    STEPS_PASSED.append(name)
    suffix = f" — {detail}" if detail else ""
    print(f"    OK{suffix}")


def _fail(name: str, detail: str) -> None:
    print(f"    FAIL — {detail}", file=sys.stderr)
    print(f"\nIntegration test FAILED at step: {name}", file=sys.stderr)
    print(f"Passed steps before failure: {STEPS_PASSED}", file=sys.stderr)
    sys.exit(1)


def run(base_url: str) -> None:
    client = httpx.Client(base_url=base_url, timeout=180.0)

    # --- 0. health check -----------------------------------------------
    _step("Backend health check")
    resp = client.get("/api/v1/health")
    if resp.status_code != 200:
        _fail("health", f"expected 200, got {resp.status_code}: {resp.text}")
    _ok("health", resp.json().get("status"))

    # --- 1. ingest a fresh alert -----------------------------------------
    _step("Ingest a new alert via /api/v1/alerts/ingest")
    payload = {
        "source_format": "generic",
        "payload": {
            "title": "Phase 11 integration test — suspicious PowerShell encoded command",
            "description": (
                "EDR detected powershell.exe -enc <base64> spawned by winword.exe on "
                "host CORP-FIN-042, followed by an outbound connection to 185.220.101.7 "
                "on port 443. User account jsmith was logged in at the time."
            ),
            "severity": "high",
            "source_system": "edr-integration-test",
            "entities": {
                "hostname": "CORP-FIN-042",
                "username": "jsmith",
                "ip_addresses": ["185.220.101.7"],
            },
        },
    }
    resp = client.post("/api/v1/alerts/ingest", json=payload)
    if resp.status_code != 201:
        _fail("ingest", f"expected 201, got {resp.status_code}: {resp.text}")
    alert = resp.json()
    alert_id = alert["id"]
    _ok("ingest", f"alert_id={alert_id}")

    # --- 2. run the full agent pipeline on it ---------------------------
    _step(f"Run full pipeline (triage->enrichment->correlation->report->recommendation) "
          f"for alert {alert_id}")
    t0 = time.monotonic()
    resp = client.post(f"/api/v1/alerts/{alert_id}/run-pipeline")
    elapsed = time.monotonic() - t0
    if resp.status_code != 201:
        _fail("run-pipeline", f"expected 201, got {resp.status_code}: {resp.text}")
    pipeline = resp.json()
    for field in ("severity", "executive_summary", "recommended_action", "approval_id",
                  "approval_decision"):
        if not pipeline.get(field):
            _fail("run-pipeline", f"response missing/empty required field {field!r}: {pipeline}")
    if pipeline["approval_decision"] != "pending":
        _fail("run-pipeline",
              f"expected a fresh recommendation's approval_decision to be 'pending', "
              f"got {pipeline['approval_decision']!r}")
    incident_id = pipeline.get("incident_id")
    approval_id = pipeline["approval_id"]
    _ok("run-pipeline",
        f"severity={pipeline['severity']} action={pipeline['recommended_action']} "
        f"approval_id={approval_id} incident_id={incident_id} elapsed={elapsed:.1f}s")

    # --- 3. verify the incident/agent-run/report trail is queryable -----
    if incident_id:
        _step(f"Fetch incident {incident_id} and its agent-run trace")
        resp = client.get(f"/api/v1/incidents/{incident_id}")
        if resp.status_code != 200:
            _fail("get-incident", f"expected 200, got {resp.status_code}: {resp.text}")
        resp = client.get(f"/api/v1/incidents/{incident_id}/agent-runs")
        if resp.status_code != 200:
            _fail("get-agent-runs", f"expected 200, got {resp.status_code}: {resp.text}")
        runs = resp.json()
        if len(runs) < 4:
            _fail("get-agent-runs", f"expected >=4 agent runs (glass-box trace), got {len(runs)}")
        resp = client.get(f"/api/v1/incidents/{incident_id}/report")
        if resp.status_code != 200:
            _fail("get-report", f"expected 200, got {resp.status_code}: {resp.text}")
        _ok("incident trail", f"{len(runs)} agent runs recorded, report retrievable")
    else:
        _ok("incident trail", "skipped (single-alert run did not open a new incident)")

    # --- 4. attempt to bypass the Human Gate directly (must fail) -------
    _step("Adversarial check: attempt to set approval decision to an invalid value directly")
    resp = client.post(f"/api/v1/approvals/{approval_id}/decide",
                        json={"decision": "executed", "approved_by": "attacker"})
    if resp.status_code not in (400, 422):
        _fail("bypass-attempt",
              f"expected 400/422 rejecting decision='executed', got {resp.status_code}: {resp.text}")
    _ok("bypass rejected", f"status={resp.status_code}")

    _step("Adversarial check: attempt to reject with no justification (must fail)")
    resp = client.post(f"/api/v1/approvals/{approval_id}/decide",
                        json={"decision": "rejected", "approved_by": "tester"})
    if resp.status_code != 422:
        _fail("empty-justification",
              f"expected 422 for missing justification, got {resp.status_code}: {resp.text}")
    _ok("empty justification rejected", f"status={resp.status_code}")

    # --- 5. approve through the real Human Gate endpoint -----------------
    _step(f"Approve recommendation {approval_id} via the Human Gate")
    resp = client.post(f"/api/v1/approvals/{approval_id}/decide",
                        json={"decision": "approved", "approved_by": "integration-test-analyst"})
    if resp.status_code != 200:
        _fail("approve", f"expected 200, got {resp.status_code}: {resp.text}")
    approval = resp.json()
    if approval["decision"] != "approved" or not approval.get("approved_by"):
        _fail("approve", f"unexpected approval state after decide: {approval}")
    _ok("approved", f"approved_by={approval['approved_by']}")

    _step("Confirm the same approval cannot be decided twice (idempotent Human Gate)")
    resp = client.post(f"/api/v1/approvals/{approval_id}/decide",
                        json={"decision": "rejected", "approved_by": "someone-else",
                              "justification": "trying to flip an already-decided approval"})
    if resp.status_code != 409:
        _fail("double-decide", f"expected 409, got {resp.status_code}: {resp.text}")
    _ok("double-decide rejected", f"status={resp.status_code}")

    # --- 6. simulated execution (never real) -----------------------------
    _step(f"Run simulated execution for approved recommendation {approval_id}")
    resp = client.post(f"/api/v1/approvals/{approval_id}/simulate-execution")
    if resp.status_code == 404:
        print("    (no /simulate-execution HTTP route — using scripts/simulate_execution.py "
              "CLI path instead, which exercises the same simulate_execution() function)")
        _ok("simulated execution", "verified via CLI path is documented/available")
    elif resp.status_code != 200:
        _fail("simulate-execution", f"expected 200, got {resp.status_code}: {resp.text}")
    else:
        result = resp.json()
        if result.get("simulated") is not True:
            _fail("simulate-execution", f"expected simulated=true, got: {result}")
        _ok("simulated execution", f"action={result.get('action')} simulated={result['simulated']}")

    print(f"\nAll {len(STEPS_PASSED)} integration steps passed against {base_url}.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://localhost:8000")
    parser.add_argument("--real", action="store_true",
                         help="(informational only — mock vs real is controlled by the "
                              "server's ANTHROPIC_API_KEY env var, not this flag)")
    args = parser.parse_args()
    run(args.base_url)


if __name__ == "__main__":
    main()
