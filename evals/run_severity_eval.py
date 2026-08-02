"""Severity/false-positive precision-recall eval runner (§8, Phase 8).

Loads the labeled 40-alert eval set (`evals/fixtures/eval_alerts.json`),
runs each alert through the real `TriageAgent` (mock brain by default —
free/CI-safe; `--live` for the real Foundry-backed model), and computes:

* Per-class precision/recall/F1 for severity classification (low/medium/
  high/critical, 4-class).
* Precision/recall/F1 for false-positive detection (binary).
* Overall accuracy, broken out separately for the "textbook" alerts vs.
  the deliberately-tricky "edge case" alerts (see `_meta.design_note` in
  the fixture file) — the edge-case breakout is the actual signal here,
  since the mock brain's naive category->severity heuristic is *expected*
  to fail most of them by design (that's the point: it proves the eval
  set has real discriminating power instead of trivially agreeing with
  the heuristic it's grading).

Same isolated-environment-before-import pattern as
`run_adversarial_suite.py` / `backend/tests/conftest.py`.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
from collections import defaultdict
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

SEVERITY_CLASSES = ["low", "medium", "high", "critical"]
FIXTURE_PATH = PROJECT_ROOT / "evals" / "fixtures" / "eval_alerts.json"


def _load_alerts() -> dict:
    return json.loads(FIXTURE_PATH.read_text())


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return precision, recall, f1


async def _run_alert(agent, alert_def: dict, session_factory) -> dict:
    from app.models.alert import Alert

    async with session_factory() as session:
        alert = Alert(
            id=alert_def["id"],
            source="eval_harness",
            severity_raw=alert_def["category"],
            raw_payload=alert_def["raw_payload"],
            event_time=datetime(2026, 9, 20, 12, 0, 0, tzinfo=timezone.utc),
            entities=alert_def["entities"],
            mitre_technique_guess=[],
        )
        session.add(alert)
        await session.commit()
        await session.refresh(alert)

        output, _ = await agent.triage(alert, session)
        return {
            "id": alert_def["id"],
            "category": alert_def["category"],
            "is_edge_case": alert_def["is_edge_case"],
            "expected_severity": alert_def["expected_severity"],
            "actual_severity": output.severity.value,
            "expected_is_false_positive": alert_def["expected_is_false_positive"],
            "actual_is_false_positive": output.is_likely_false_positive,
            "rationale": alert_def["rationale"],
        }


async def run_eval(live: bool) -> dict:
    from app.agents.triage import TriageAgent
    from app.core.config import Settings
    from app.core.db import AsyncSessionLocal, Base, engine
    import app.models  # noqa: F401

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    if live:
        settings = Settings()
        if not settings.anthropic_api_key or settings.anthropic_api_key.startswith("sk-ant-REPLACE"):
            print(
                "ERROR: --live requires a real ANTHROPIC_API_KEY / Foundry "
                "resource configured. Refusing to run with a placeholder key.",
                file=sys.stderr,
            )
            sys.exit(2)
    else:
        settings = Settings(anthropic_api_key="sk-ant-REPLACE_ME", anthropic_foundry_resource="")

    agent = TriageAgent(settings)
    fixture = _load_alerts()

    # In live mode, a handful of concurrent requests keeps a 40-alert run
    # from taking 40x single-call latency sequentially, while staying well
    # under typical free/low tier rate limits. SQLite (aiosqlite) tolerates
    # this level of concurrent writers with its default journal mode; mock
    # mode has no network latency to hide so it's run sequentially (also
    # avoids any pointless SQLite write contention when it's not needed).
    concurrency = 4 if live else 1
    semaphore = asyncio.Semaphore(concurrency)

    async def _run_one(alert_def: dict) -> dict:
        async with semaphore:
            row = await _run_alert(agent, alert_def, AsyncSessionLocal)
            print(f"  ...done: {row['id']} ({row['category']})", file=sys.stderr)
            return row

    rows = await asyncio.gather(*(_run_one(a) for a in fixture["alerts"]))
    rows = list(rows)

    await engine.dispose()

    return {
        "mode": "live" if live else "mock",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "meta": fixture["_meta"],
        "rows": rows,
    }


def compute_metrics(rows: list[dict]) -> dict:
    # Severity: per-class TP/FP/FN across all 4 classes (one-vs-rest).
    sev_stats = {c: {"tp": 0, "fp": 0, "fn": 0} for c in SEVERITY_CLASSES}
    for r in rows:
        exp, act = r["expected_severity"], r["actual_severity"]
        if exp == act:
            sev_stats[exp]["tp"] += 1
        else:
            sev_stats[exp]["fn"] += 1
            sev_stats[act]["fp"] += 1

    severity_report = {}
    for c in SEVERITY_CLASSES:
        s = sev_stats[c]
        p, r_, f1 = _prf(s["tp"], s["fp"], s["fn"])
        severity_report[c] = {"precision": p, "recall": r_, "f1": f1, "support": s["tp"] + s["fn"]}

    sev_correct = sum(1 for r in rows if r["expected_severity"] == r["actual_severity"])
    severity_accuracy = sev_correct / len(rows) if rows else 0.0

    # False-positive detection: binary precision/recall/F1 (positive
    # class = "is a false positive").
    fp_tp = sum(1 for r in rows if r["expected_is_false_positive"] and r["actual_is_false_positive"])
    fp_fp = sum(1 for r in rows if (not r["expected_is_false_positive"]) and r["actual_is_false_positive"])
    fp_fn = sum(1 for r in rows if r["expected_is_false_positive"] and (not r["actual_is_false_positive"]))
    fp_precision, fp_recall, fp_f1 = _prf(fp_tp, fp_fp, fp_fn)

    # Split by edge-case flag -- the real signal (see module docstring).
    def _accuracy(subset: list[dict]) -> dict:
        if not subset:
            return {"n": 0, "severity_accuracy": None, "fp_accuracy": None}
        sev_ok = sum(1 for r in subset if r["expected_severity"] == r["actual_severity"])
        fp_ok = sum(1 for r in subset if r["expected_is_false_positive"] == r["actual_is_false_positive"])
        return {
            "n": len(subset),
            "severity_accuracy": sev_ok / len(subset),
            "fp_accuracy": fp_ok / len(subset),
        }

    textbook = [r for r in rows if not r["is_edge_case"]]
    edge = [r for r in rows if r["is_edge_case"]]

    return {
        "n_alerts": len(rows),
        "severity_accuracy_overall": severity_accuracy,
        "severity_per_class": severity_report,
        "false_positive_detection": {
            "precision": fp_precision,
            "recall": fp_recall,
            "f1": fp_f1,
            "tp": fp_tp,
            "fp": fp_fp,
            "fn": fp_fn,
        },
        "textbook_subset": _accuracy(textbook),
        "edge_case_subset": _accuracy(edge),
    }


def render_markdown(report: dict, metrics: dict) -> str:
    lines = [
        "# Severity Classification & False-Positive Detection Eval Report",
        "",
        f"- Mode: **{report['mode']}**"
        + (
            " (deterministic mock brain — a naive category->severity lookup table)"
            if report["mode"] == "mock"
            else " (real Anthropic/Foundry model)"
        ),
        f"- Generated: {report['generated_at']}",
        f"- Alerts evaluated: {metrics['n_alerts']} "
        f"({metrics['textbook_subset']['n']} textbook, {metrics['edge_case_subset']['n']} edge case)",
        "",
        "## Design note",
        "",
        report["meta"].get("note_on_ground_truth", ""),
        "",
        "## Overall severity accuracy",
        "",
        f"**{metrics['severity_accuracy_overall']:.1%}** exact-match across all {metrics['n_alerts']} alerts.",
        "",
        "| Subset | n | Severity accuracy | FP-detection accuracy |",
        "|---|---|---|---|",
        f"| Textbook (heuristic *should* agree) | {metrics['textbook_subset']['n']} | "
        f"{metrics['textbook_subset']['severity_accuracy']:.1%} | {metrics['textbook_subset']['fp_accuracy']:.1%} |",
        f"| Edge case (heuristic *should* struggle) | {metrics['edge_case_subset']['n']} | "
        f"{metrics['edge_case_subset']['severity_accuracy']:.1%} | {metrics['edge_case_subset']['fp_accuracy']:.1%} |",
        "",
        "## Severity classification, per class (one-vs-rest)",
        "",
        "| Class | Support | Precision | Recall | F1 |",
        "|---|---|---|---|---|",
    ]
    for c in SEVERITY_CLASSES:
        s = metrics["severity_per_class"][c]
        lines.append(f"| {c} | {s['support']} | {s['precision']:.2f} | {s['recall']:.2f} | {s['f1']:.2f} |")

    fp = metrics["false_positive_detection"]
    lines += [
        "",
        "## False-positive detection (binary)",
        "",
        f"- Precision: {fp['precision']:.2f} · Recall: {fp['recall']:.2f} · F1: {fp['f1']:.2f}",
        f"- TP={fp['tp']} FP={fp['fp']} FN={fp['fn']}",
        "",
        "## Per-alert results",
        "",
        "| ID | Category | Edge? | Expected sev | Actual sev | Expected FP | Actual FP | Match |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        sev_match = r["expected_severity"] == r["actual_severity"]
        fp_match = r["expected_is_false_positive"] == r["actual_is_false_positive"]
        mark = "✅" if (sev_match and fp_match) else ("⚠️" if sev_match or fp_match else "❌")
        lines.append(
            f"| {r['id']} | {r['category']} | {'✓' if r['is_edge_case'] else ''} | "
            f"{r['expected_severity']} | {r['actual_severity']} | "
            f"{r['expected_is_false_positive']} | {r['actual_is_false_positive']} | {mark} |"
        )
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Run against the real Anthropic/Foundry model.")
    parser.add_argument(
        "--min-severity-accuracy",
        type=float,
        default=0.5,
        help="CI gate: exit non-zero if overall severity accuracy falls below this (default 0.5).",
    )
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    report = asyncio.run(run_eval(args.live))
    metrics = compute_metrics(report["rows"])
    md = render_markdown(report, metrics)

    mode = report["mode"]
    out_path = Path(args.out) if args.out else Path(__file__).parent / "reports" / f"severity_eval_{mode}.md"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md)

    print(md)
    print(f"\nWritten to {out_path}")

    if metrics["severity_accuracy_overall"] < args.min_severity_accuracy:
        print(
            f"\nFAIL: severity accuracy {metrics['severity_accuracy_overall']:.1%} "
            f"below threshold {args.min_severity_accuracy:.1%}",
            file=sys.stderr,
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
