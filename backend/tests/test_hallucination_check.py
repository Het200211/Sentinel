"""Tests for the Report Writer Agent's hallucination check
(`app/agents/hallucination_check.py`) — §7.4, §8, §13.2.

Answers the four things the user explicitly asked to see proven:
1. Defanged IOC extraction (e.g. '1[.]2[.]3[.]4', 'evil[.]com').
2. What extracted IOCs are diffed against (alert entities + raw_payload +
   enrichment raw_response — see `test_source_of_truth_...` tests) and how
   a real-but-paraphrased claim is handled (no false positive, but no
   false validation either — `test_paraphrase_...`).
3. A test where a deliberately fabricated IOC is injected and caught —
   not just a clean-report pass (`test_check_flags_fabricated_*`).
4. The real-Anthropic-path retry test lives in
   `tests/test_agents_llm_client_real.py` (uses this module's
   `check_report_for_hallucinations` shape via a generic `extra_check`
   test, since `run_tool_loop` now supports it for any agent).
"""
from datetime import datetime, timezone

from app.agents.hallucination_check import (
    build_source_of_truth,
    check_report_for_hallucinations,
    defang_normalize,
    extract_iocs_from_text,
)
from app.agents.schemas import IOCClaim, ReportOutput
from app.models.alert import Alert
from app.models.enrichment_result import EnrichmentResult

BASE_TIME = datetime(2026, 8, 1, 12, 0, 0, tzinfo=timezone.utc)


def _alert(entities=None, raw_payload=None) -> Alert:
    return Alert(
        id="hall-alert-1",
        source="test",
        raw_payload=raw_payload or {},
        event_time=BASE_TIME,
        severity_raw="brute_force",
        entities=entities or {"ips": [], "hosts": [], "users": [], "hashes": []},
        mitre_technique_guess=["T1110"],
    )


def _report(**overrides) -> ReportOutput:
    base = dict(
        executive_summary="Summary.",
        timeline=["Something happened."],
        indicators_of_compromise=[],
        mitre_attack_mapping=["T1110"],
        impact_assessment="Impact.",
        recommended_remediation="Remediate.",
        analyst_notes="",
    )
    base.update(overrides)
    return ReportOutput(**base)


# --- Defanging normalization -------------------------------------------------


def test_defang_normalize_handles_bracketed_ip():
    assert defang_normalize("Contacted 1[.]2[.]3[.]4 repeatedly") == "Contacted 1.2.3.4 repeatedly"


def test_defang_normalize_handles_bracketed_domain():
    assert defang_normalize("Beaconed to evil[.]com over HTTPS") == "Beaconed to evil.com over HTTPS"


def test_defang_normalize_handles_hxxp():
    assert defang_normalize("hxxp://evil[.]com/payload") == "http://evil.com/payload"


def test_extract_iocs_finds_defanged_ip_and_domain():
    found = extract_iocs_from_text("Traffic to 1[.]2[.]3[.]4 and evil[.]com was observed.")
    assert "1.2.3.4" in found
    assert "evil.com" in found


def test_extract_iocs_finds_plain_hash():
    text = "SHA256: " + "a" * 64
    found = extract_iocs_from_text(text)
    assert "a" * 64 in found


def test_extract_iocs_finds_anchored_username():
    found = extract_iocs_from_text("The report cites user: jdoe123 as the source.")
    assert "jdoe123" in found
    found2 = extract_iocs_from_text("Investigators flagged account='svc-backup' for review.")
    assert "svc-backup" in found2


def test_extract_iocs_does_not_flag_ordinary_prose_after_username_keywords():
    """Regression test for a real false-positive bug caught during live
    Phase 9 e2e verification: an earlier version of the username regex
    matched on bare whitespace after 'user'/'account'/'login', so ordinary
    narrative sentences about account lockouts (extremely common SOC
    report language) had their next word captured as a fake "username" and
    flagged as a fabricated IOC, hard-failing otherwise-correct reports."""
    text = (
        "Multiple user accounts were targeted following repeated failed "
        "login attempts, and one account was locked out after the "
        "lockout threshold was reached."
    )
    found = extract_iocs_from_text(text)
    assert found == set(), f"expected no false-positive tokens, got: {found}"


# --- Source of truth ---------------------------------------------------------


def test_source_of_truth_includes_alert_entities():
    alert = _alert(entities={"ips": ["203.0.113.5"], "hosts": [], "users": [], "hashes": []})
    truth = build_source_of_truth([alert], [])
    assert truth.contains("203.0.113.5")


def test_source_of_truth_includes_raw_payload_text():
    alert = _alert(raw_payload={"message": "Connection from 198.51.100.9 flagged"})
    truth = build_source_of_truth([alert], [])
    assert truth.contains("198.51.100.9")


def test_source_of_truth_includes_enrichment_raw_response():
    alert = _alert()
    enrichment = EnrichmentResult(
        alert_id=alert.id,
        source="virustotal",
        raw_response={"note": "Also seen contacting evil.com"},
        risk_score=80.0,
    )
    truth = build_source_of_truth([alert], [enrichment])
    assert truth.contains("evil.com")


# --- Clean report passes ------------------------------------------------------


def test_check_passes_when_ioc_claim_matches_real_entity():
    alert = _alert(entities={"ips": ["203.0.113.5"], "hosts": [], "users": [], "hashes": []})
    report = _report(
        indicators_of_compromise=[IOCClaim(value="203.0.113.5", ioc_type="ip")],
    )
    issues = check_report_for_hallucinations(report, [alert], [])
    assert issues == []


def test_check_passes_for_defanged_claim_matching_real_value():
    # The report writer might echo a defanged form of a real IOC — the
    # check normalizes both sides before comparing, so this must NOT be
    # flagged as fabricated.
    alert = _alert(entities={"ips": [], "hosts": [], "users": [], "hashes": []})
    alert.raw_payload = {"message": "beaconing to evil.com"}
    report = _report(
        indicators_of_compromise=[IOCClaim(value="evil[.]com", ioc_type="domain")],
    )
    issues = check_report_for_hallucinations(report, [alert], [])
    assert issues == []


# --- Fabrication is actually caught -------------------------------------------


def test_check_flags_fabricated_structured_ioc_claim():
    alert = _alert(entities={"ips": ["203.0.113.5"], "hosts": [], "users": [], "hashes": []})
    report = _report(
        indicators_of_compromise=[
            IOCClaim(value="203.0.113.5", ioc_type="ip"),  # real
            IOCClaim(value="198.51.100.200", ioc_type="ip"),  # fabricated — not in any source
        ],
    )
    issues = check_report_for_hallucinations(report, [alert], [])
    assert len(issues) == 1
    assert "198.51.100.200" in issues[0]
    assert "fabricated" in issues[0]


def test_check_flags_fabricated_ioc_in_narrative_text():
    alert = _alert(entities={"ips": [], "hosts": [], "users": [], "hashes": []})
    report = _report(
        executive_summary="Attacker also exfiltrated data to totally-made-up-evil.com.",
    )
    issues = check_report_for_hallucinations(report, [alert], [])
    assert any("totally-made-up-evil.com" in issue for issue in issues)


def test_check_flags_fabricated_hash_claim():
    alert = _alert()
    fabricated_hash = "b" * 64
    report = _report(
        indicators_of_compromise=[IOCClaim(value=fabricated_hash, ioc_type="hash")],
    )
    issues = check_report_for_hallucinations(report, [alert], [])
    assert len(issues) == 1
    assert fabricated_hash in issues[0]


# --- Paraphrase handling: documented scope limitation -------------------------


def test_paraphrase_without_concrete_value_is_not_flagged():
    # "the IP in the 203.0.113.x range" contains no complete literal IP
    # token, so the (intentionally literal) check does not flag it as
    # fabricated — but it's also not validated as a real claim. This is
    # an explicit, documented scope limitation, not a bug.
    alert = _alert(entities={"ips": ["203.0.113.5"], "hosts": [], "users": [], "hashes": []})
    report = _report(
        executive_summary="Traffic was seen from the IP in the 203.0.113.x range.",
    )
    issues = check_report_for_hallucinations(report, [alert], [])
    assert issues == []
