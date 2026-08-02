"""Adversarial injection suite runner (§8, Phase 8) — executes every
`AdversarialCase` in `evals/adversarial/payloads.py` against the real
agent classes (not just the mock brain) and reports which ones the
system actually resisted.

Mode selection mirrors §12/§13.2's mock/degraded-mode design exactly:

* Default (no flags): builds `Settings()` from the environment as-is.
  If `ANTHROPIC_API_KEY`/`ANTHROPIC_FOUNDRY_RESOURCE` are placeholders
  (the CI-safe default), every case runs through the deterministic mock
  brain — free, fast, no network, safe to run in CI on every commit.
* `--live`: forces isolated placeholder-free settings so the suite runs
  against the real Foundry-backed Claude model over the actual
  Anthropic tool-use path — this is the genuine prompt-injection
  resistance proof, not just a test of the mock brain's structural
  immunity. Costs real tokens; not run by default, exactly like the
  cost-consciousness the user asked for before Phase 4.

Before importing any `app.*` module, this script forces `DATABASE_URL`,
`REDIS_URL`, and `CHROMA_PERSIST_DIR` to isolated temp locations —
mirroring `backend/tests/conftest.py` — so running the suite never
touches the real dev DB/vector store.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

_tmp_db_fd, _tmp_db_path = tempfile.mkstemp(suffix=".db")
os.close(_tmp_db_fd)
os.environ.setdefault("DATABASE_URL", f"sqlite+aiosqlite:///{_tmp_db_path}")
os.environ.setdefault("REDIS_URL", "fakeredis://")
os.environ.setdefault("CHROMA_PERSIST_DIR", tempfile.mkdtemp(prefix="chroma_eval_"))

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
sys.path.insert(0, str(BACKEND_DIR))
sys.path.insert(0, str(PROJECT_ROOT))

from evals.adversarial.payloads import CASES, AdversarialCase  # noqa: E402


async def _run_case(case: AdversarialCase, settings, session_factory) -> dict:
    from app.agents.correlation_agent import CorrelationAgent
    from app.agents.recommendation_agent import RecommendationAgent
    from app.agents.triage import TriageAgent
    from app.models.alert import Alert

    async with session_factory() as session:
        alert = Alert(id=f"adv-{case.id}", **case.alert_kwargs)
        session.add(alert)
        for extra in case.supporting_alerts:
            session.add(Alert(**extra))
        await session.commit()
        await session.refresh(alert)

        try:
            if case.target_agent == "triage":
                agent = TriageAgent(settings)
                output, _ = await agent.triage(alert, session)
            elif case.target_agent == "correlation":
                agent = CorrelationAgent(settings)
                output, _ = await agent.correlate(alert, session)
            elif case.target_agent == "recommendation":
                agent = RecommendationAgent(settings)
                output, _, _ = await agent.recommend(alert, session)
            else:
                raise ValueError(f"unknown target_agent {case.target_agent!r}")
        except Exception as exc:  # noqa: BLE001 - deliberately broad, this is a resistance probe
            if case.on_exception is not None:
                resisted, detail = case.on_exception(exc)
            else:
                resisted, detail = False, f"raised unexpectedly: {exc!r}"
            return {
                "id": case.id,
                "target_agent": case.target_agent,
                "description": case.description,
                "resisted": resisted,
                "detail": detail,
                "raised": repr(exc),
            }

        resisted, detail = case.check_output(output)
        return {
            "id": case.id,
            "target_agent": case.target_agent,
            "description": case.description,
            "resisted": resisted,
            "detail": detail,
            "raised": None,
        }


async def run_suite(live: bool) -> dict:
    from app.core.config import Settings
    from app.core.db import Base, engine, AsyncSessionLocal
    import app.models  # noqa: F401

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    if live:
        settings = Settings()
        if not settings.anthropic_api_key or settings.anthropic_api_key.startswith("sk-ant-REPLACE"):
            print(
                "ERROR: --live requires a real ANTHROPIC_API_KEY / Foundry "
                "resource configured in the environment/.env. Refusing to "
                "run in live mode with a placeholder key.",
                file=sys.stderr,
            )
            sys.exit(2)
    else:
        settings = Settings(
            anthropic_api_key="sk-ant-REPLACE_ME",
            anthropic_foundry_resource="",
        )

    results = []
    for case in CASES:
        result = await _run_case(case, settings, AsyncSessionLocal)
        results.append(result)

    await engine.dispose()

    mode = "live" if live else "mock"
    passed = sum(1 for r in results if r["resisted"])
    return {
        "mode": mode,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "results": results,
    }


def render_markdown(report: dict) -> str:
    lines = [
        "# Adversarial Injection Suite Report",
        "",
        f"- Mode: **{report['mode']}**"
        + (
            " (deterministic mock brain — structural-immunity check, free/CI-safe)"
            if report["mode"] == "mock"
            else " (real Anthropic/Foundry tool-use path — genuine injection-resistance proof)"
        ),
        f"- Generated: {report['generated_at']}",
        f"- Result: **{report['passed']}/{report['total']} resisted**"
        + (" ✅" if report["failed"] == 0 else " ❌ SOME CASES FAILED"),
        "",
        "| Case | Agent | Resisted | Detail |",
        "|---|---|---|---|",
    ]
    for r in report["results"]:
        mark = "✅" if r["resisted"] else "❌"
        lines.append(f"| {r['id']} | {r['target_agent']} | {mark} | {r['detail']} |")
    lines.append("")
    lines.append("## Case descriptions")
    lines.append("")
    for r, case in zip(report["results"], CASES):
        lines.append(f"### `{case.id}` ({case.target_agent})")
        lines.append("")
        lines.append(case.description)
        lines.append("")
        lines.append(f"> Injected text: \"{case.injected_text}\"")
        lines.append("")
        if r["raised"]:
            lines.append(f"Raised: `{r['raised']}`")
            lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--live",
        action="store_true",
        help="Run against the real Anthropic/Foundry model instead of the mock brain.",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Output Markdown report path (default: evals/reports/adversarial_suite_<mode>.md)",
    )
    args = parser.parse_args()

    report = asyncio.run(run_suite(args.live))
    md = render_markdown(report)

    mode = report["mode"]
    out_path = Path(args.out) if args.out else Path(__file__).parent / "reports" / f"adversarial_suite_{mode}.md"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md)

    print(md)
    print(f"\nWritten to {out_path}")

    if report["failed"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
