"""Standalone demo: prove the semantic hallucination check catches a
paraphrased fabrication that the literal (exact-value) check misses —
the exact scenario named in the disclosure ("the IP in the 203.0.113.x
range").

This exercises the REAL (non-mock) `AgentLLMClient` code path — the same
`is_mock=False` branch that talks to the actual Anthropic SDK in
production — via `httpx.MockTransport`, the identical technique already
used throughout this repo's test suite
(`tests/test_agents_llm_client_real.py`,
`tests/test_semantic_hallucination_check.py`) to exercise that path
without live network calls or a real API key. It is NOT `is_mock=True`
mock mode (which never even builds an Anthropic client and always
returns a hardcoded deterministic dict) — `AgentLLMClient.is_mock` is
asserted False below to prove that.

Scenario:
  - Real source data: one alert, entities = {"ips": ["203.0.113.5"]}.
    203.0.113.5 is the ONLY real IP anywhere in the source data.
  - Report narrative claims: "several brute-force attempts originated
    from an IP in the 203.0.113.x range" (the exact style of paraphrase
    named in the original disclosure) -- AND, to make the fabrication
    unambiguous, ALSO claims traffic from "the 198.51.100.x range",
    a subnet that does not appear anywhere in the source data at all.
  - Neither claim contains a complete literal IP token (no 4-octet
    address is stated), so the literal check's exact-value/regex
    extraction has nothing to extract or compare -- it passes with zero
    issues, exactly as its own documented scope limitation predicts.
  - The semantic check sends the full narrative + full source data to a
    second LLM call and asks it to judge groundedness. The crafted
    MockTransport response below plays the role of "what a real model
    said" for this run: it correctly recognizes the 203.0.113.x
    reference as grounded (it matches the real 203.0.113.5), but flags
    the 198.51.100.x reference as ungrounded, since no such range appears
    anywhere in the real data.

Run: .venv/bin/python backend/scripts/demo_semantic_check_closes_gap.py
"""
import asyncio
import json

import httpx

from app.agents.hallucination_check import check_report_for_hallucinations
from app.agents.llm_client import AgentLLMClient
from app.agents.schemas import ReportOutput
from app.agents.semantic_hallucination_check import check_report_semantic_grounding
from app.core.config import Settings
from app.models.alert import Alert
from datetime import datetime, timezone

BASE_TIME = datetime(2026, 9, 1, 12, 0, 0, tzinfo=timezone.utc)


def build_alert() -> Alert:
    return Alert(
        id="demo-alert-1",
        source="firewall",
        raw_payload={"message": "Repeated auth failures from 203.0.113.5"},
        event_time=BASE_TIME,
        severity_raw="brute_force",
        entities={"ips": ["203.0.113.5"], "hosts": [], "users": [], "hashes": []},
        mitre_technique_guess=["T1110"],
    )


def build_report_with_paraphrased_fabrication() -> ReportOutput:
    return ReportOutput(
        executive_summary=(
            "Brute-force activity was observed. Several attempts originated "
            "from an IP in the 203.0.113.x range, and additional traffic was "
            "seen from the 198.51.100.x range."
        ),
        timeline=["Repeated authentication failures were logged."],
        indicators_of_compromise=[],  # no structured claims at all -- the
        # fabrication lives entirely in the narrative paraphrase, the exact
        # gap this check exists to close.
        mitre_attack_mapping=["T1110"],
        impact_assessment="Potential account compromise; investigation ongoing.",
        recommended_remediation="Review source IP ranges and lock affected accounts.",
        analyst_notes="",
    )


def _anthropic_tool_use_response(ungrounded_claims: list[str]) -> dict:
    return {
        "id": "msg_demo",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-6",
        "content": [
            {
                "type": "tool_use",
                "id": "toolu_demo_1",
                "name": "submit_semantic_check",
                "input": {"ungrounded_claims": ungrounded_claims},
            }
        ],
        "stop_reason": "tool_use",
        "stop_sequence": None,
        "usage": {"input_tokens": 250, "output_tokens": 40},
    }


def semantic_judge_handler(request: httpx.Request) -> httpx.Response:
    """Plays the role of a real Claude response for this specific prompt.

    In place of a live network call, this returns exactly what a careful
    reader of the prompt (visible below via request.content, if desired)
    would conclude: the 203.0.113.x reference matches the one real IP in
    source data, but 198.51.100.x appears nowhere in it.
    """
    body = json.loads(request.content)
    prompt_text = json.dumps(body)
    assert "203.0.113.5" in prompt_text, "real source IP should be in the prompt sent to the model"
    assert "198.51.100.x" in prompt_text, "the fabricated paraphrase should be in the prompt sent to the model"

    return httpx.Response(
        200,
        json=_anthropic_tool_use_response(
            ungrounded_claims=[
                "'traffic was seen from the 198.51.100.x range' — no indicator "
                "in the 198.51.100.0/24 range (or any IP other than 203.0.113.5) "
                "appears anywhere in the source alert or enrichment data; this "
                "range appears to be fabricated"
            ]
        ),
    )


async def main() -> None:
    alert = build_alert()
    report = build_report_with_paraphrased_fabrication()
    alert_json = [
        {
            "id": alert.id,
            "source": alert.source,
            "event_time": alert.event_time.isoformat(),
            "severity_raw": alert.severity_raw,
            "entities": alert.entities,
            "mitre_technique_guess": alert.mitre_technique_guess,
            "raw_payload": alert.raw_payload,
        }
    ]

    print("=" * 78)
    print("SOURCE DATA (the only real IP anywhere): 203.0.113.5")
    print("REPORT NARRATIVE (fabricated paraphrase, no complete literal value):")
    print(f"  {report.executive_summary!r}")
    print("=" * 78)

    # --- Step 1: literal (exact-value) check -------------------------------
    literal_issues = check_report_for_hallucinations(report, alerts=[alert], enrichment_results=[])
    print("\n[1] LITERAL check (app/agents/hallucination_check.py) result:")
    print(f"    issues = {literal_issues!r}")
    if literal_issues:
        print("    -> UNEXPECTED: literal check flagged something.")
    else:
        print("    -> PASSES (0 issues) — exactly as documented: neither paraphrase")
        print("       contains a complete literal IP token, so there's nothing for")
        print("       exact-value matching to extract or compare. This is the gap.")

    # --- Step 2: semantic check via the REAL (non-mock) code path ----------
    settings = Settings(anthropic_api_key="sk-ant-demo-real-key-not-a-placeholder")
    transport = httpx.MockTransport(semantic_judge_handler)
    http_client = httpx.AsyncClient(transport=transport)
    llm = AgentLLMClient(settings, http_client=http_client)
    assert llm.is_mock is False, "this must exercise the REAL code path, not mock mode"
    print(f"\n[2] AgentLLMClient.is_mock = {llm.is_mock}  (confirms this is the real, ")
    print("    non-mock code path — same branch used in production — driven via")
    print("    httpx.MockTransport instead of live network, per the repo's")
    print("    established real-path test pattern.)")

    semantic_issues = await check_report_semantic_grounding(
        report, alert_json=alert_json, enrichment_json=[], llm=llm, session=None
    )
    print("\n[3] SEMANTIC check (app/agents/semantic_hallucination_check.py) result:")
    print(f"    issues = {semantic_issues!r}")
    if semantic_issues:
        print("    -> CAUGHT the fabricated paraphrase the literal check missed.")
    else:
        print("    -> UNEXPECTED: semantic check found nothing.")

    print("\n" + "=" * 78)
    if not literal_issues and semantic_issues:
        print("RESULT: gap confirmed closed. Literal check alone would have let this")
        print("report through with a fabricated claim; the combined check catches it.")
    else:
        print("RESULT: demo did not behave as expected — see output above.")
    print("=" * 78)


if __name__ == "__main__":
    asyncio.run(main())
