"""LIVE (real, non-scripted) run of the semantic hallucination check
against the actual configured model — no `httpx.MockTransport`, no
crafted response. Uses `Settings()` (loads real `.env`/`ANTHROPIC_API_KEY`
+ `ANTHROPIC_FOUNDRY_RESOURCE`) and lets `AgentLLMClient` make a genuine
network call, exactly like production. Same exact scenario as
`demo_semantic_check_closes_gap.py` (paraphrased 198.51.100.x fabrication
alongside a real 203.0.113.x/203.0.113.5 reference), but this time the
"[3] SEMANTIC check result" below is the model's own, unscripted answer.

Run: PYTHONPATH=. .venv/bin/python backend/scripts/demo_semantic_check_live_real_call.py
"""
import asyncio
from datetime import datetime, timezone

from app.agents.hallucination_check import check_report_for_hallucinations
from app.agents.llm_client import AgentLLMClient
from app.agents.schemas import ReportOutput
from app.agents.semantic_hallucination_check import check_report_semantic_grounding
from app.core.config import Settings
from app.core.config import is_placeholder
from app.models.alert import Alert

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
        indicators_of_compromise=[],
        mitre_attack_mapping=["T1110"],
        impact_assessment="Potential account compromise; investigation ongoing.",
        recommended_remediation="Review source IP ranges and lock affected accounts.",
        analyst_notes="",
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
    print("LIVE RUN — real model, real network call, no MockTransport")
    print("SOURCE DATA (the only real IP anywhere): 203.0.113.5")
    print("REPORT NARRATIVE (fabricated paraphrase, no complete literal value):")
    print(f"  {report.executive_summary!r}")
    print("=" * 78)

    literal_issues = check_report_for_hallucinations(report, alerts=[alert], enrichment_results=[])
    print("\n[1] LITERAL check result:")
    print(f"    issues = {literal_issues!r}")

    settings = Settings()
    print(f"\n[2] Settings loaded from real .env — anthropic_api_key is placeholder: "
          f"{is_placeholder(settings.anthropic_api_key)}")
    print(f"    anthropic_foundry_resource set: {bool(getattr(settings, 'anthropic_foundry_resource', ''))}")

    llm = AgentLLMClient(settings)  # no http_client override -- real Anthropic/Foundry client
    print(f"    AgentLLMClient.is_mock = {llm.is_mock}")
    if llm.is_mock:
        print("    ABORTING: no real key configured, this would silently fall back to mock mode.")
        return

    print("\n[3] Making the REAL network call now (no crafted response)...")
    semantic_issues = await check_report_semantic_grounding(
        report, alert_json=alert_json, enrichment_json=[], llm=llm, session=None
    )
    print("\n[3] SEMANTIC check — genuine, unscripted model result:")
    print(f"    issues = {semantic_issues!r}")

    print("\n" + "=" * 78)
    if not literal_issues and semantic_issues:
        print("RESULT: real model call independently caught the fabrication that the")
        print("literal check missed.")
    elif not literal_issues and not semantic_issues:
        print("RESULT: real model call did NOT flag anything -- reporting honestly, not")
        print("hiding this. The literal check still passed with 0 issues either way.")
    else:
        print("RESULT: see raw output above.")
    print("=" * 78)


if __name__ == "__main__":
    asyncio.run(main())
