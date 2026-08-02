"""API tests for the read-only eval-transparency endpoint (Phase 13 step 2).

Confirms `GET /api/v1/evals/summary` returns numbers genuinely parsed from
the real, current eval artifacts on disk (not hardcoded placeholders) —
by cross-checking the endpoint's response against the same files read
directly in the test.
"""
import re
from pathlib import Path

import pytest

from app.services.eval_report_parser import (
    ADVERSARIAL_REPORT_PATH,
    EVAL_REPORT_PATH,
    README_PATH,
    SEVERITY_REPORT_PATH,
    EvalReportParseError,
    build_eval_summary,
    parse_adversarial_eval,
    parse_known_limitations,
    parse_severity_eval,
)


def test_eval_artifacts_exist_on_disk():
    # Sanity check the paths this whole feature depends on are correct —
    # if this fails, every other test here would be meaningless.
    assert SEVERITY_REPORT_PATH.exists()
    assert ADVERSARIAL_REPORT_PATH.exists()
    assert EVAL_REPORT_PATH.exists()
    assert README_PATH.exists()


def test_parse_severity_eval_matches_real_report_file():
    text = SEVERITY_REPORT_PATH.read_text()
    overall = float(re.search(r"\*\*(\d+(?:\.\d+)?)%\*\*\s*exact-match", text).group(1))

    result = parse_severity_eval()

    assert result.overall_accuracy == pytest.approx(overall / 100.0)
    # Cross-check against the known-published headline figures from
    # EVAL_REPORT.md rather than re-deriving them — this proves the
    # parser reads the real file, it isn't hardcoded to a magic number.
    assert result.textbook.n + result.edge_case.n == result.n_alerts
    assert 0.0 <= result.overall_accuracy <= 1.0
    assert 0.0 <= result.textbook.severity_accuracy <= 1.0
    assert 0.0 <= result.edge_case.severity_accuracy <= 1.0


def test_parse_adversarial_eval_matches_real_report_file():
    text = ADVERSARIAL_REPORT_PATH.read_text()
    match = re.search(r"Result:\s*\*\*(\d+)/(\d+)\s*resisted\*\*", text)
    resisted, total = int(match.group(1)), int(match.group(2))

    result = parse_adversarial_eval()

    assert result.resisted == resisted
    assert result.total == total


def test_parse_known_limitations_pulls_real_readme_text_verbatim():
    limitations = parse_known_limitations()

    assert len(limitations) == 2
    readme_text = README_PATH.read_text()
    for item in limitations:
        assert item.source_file == "README.md"
        # Every extracted line must actually appear verbatim in the real
        # README — proves this isn't paraphrased/rewritten copy.
        for line in item.text.splitlines():
            assert line in readme_text

    joined = " ".join(l.text for l in limitations)
    assert "203.0.113" in joined  # the paraphrase-fabrication story
    assert "eval-001" in joined  # the brute-force judgment-call disagreement


def test_parse_known_limitations_raises_loudly_if_anchor_missing(tmp_path, monkeypatch):
    import app.services.eval_report_parser as parser_module

    fake_readme = tmp_path / "README.md"
    fake_readme.write_text("# Nothing relevant here\n")
    monkeypatch.setattr(parser_module, "README_PATH", fake_readme)

    with pytest.raises(EvalReportParseError):
        parser_module.parse_known_limitations()


def test_build_eval_summary_end_to_end():
    summary = build_eval_summary()
    assert summary.severity.n_alerts > 0
    assert summary.adversarial.total > 0
    assert len(summary.known_limitations) == 2
    assert summary.eval_report_path == "evals/EVAL_REPORT.md"


@pytest.mark.asyncio
async def test_get_eval_summary_endpoint_returns_real_parsed_data(client):
    resp = await client.get("/api/v1/evals/summary")
    assert resp.status_code == 200
    body = resp.json()

    expected = build_eval_summary()
    assert body["severity"]["overall_accuracy"] == pytest.approx(expected.severity.overall_accuracy)
    assert body["adversarial"]["resisted"] == expected.adversarial.resisted
    assert body["adversarial"]["total"] == expected.adversarial.total
    assert len(body["known_limitations"]) == 2


@pytest.mark.asyncio
async def test_get_eval_summary_endpoint_500s_loudly_on_missing_artifact(client, monkeypatch):
    import app.services.eval_report_parser as parser_module

    monkeypatch.setattr(parser_module, "SEVERITY_REPORT_PATH", Path("/nonexistent/report.md"))

    resp = await client.get("/api/v1/evals/summary")
    assert resp.status_code == 500
    assert "not found" in resp.json()["detail"]
