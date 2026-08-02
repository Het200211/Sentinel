"use client";

import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "@/lib/api";
import type { EvalSummary } from "@/lib/types";

/** Renders a percentage from a 0..1 fraction, one decimal place. */
function pct(fraction: number): string {
  return `${(fraction * 100).toFixed(1)}%`;
}

export default function GuardrailsPage() {
  const [summary, setSummary] = useState<EvalSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [pageError, setPageError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setPageError(null);
    try {
      setSummary(await api.get<EvalSummary>("/api/v1/evals/summary"));
    } catch (err) {
      setPageError(
        err instanceof ApiError
          ? `Failed to load eval summary (HTTP ${err.status})`
          : "Failed to load eval summary"
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold text-zinc-50">Guardrails &amp; Eval Transparency</h1>
        <p className="mt-1 max-w-3xl text-sm text-zinc-400">
          These are the real, current numbers from this project&apos;s own eval harness
          — parsed live from{" "}
          {summary ? (
            <span className="font-mono text-zinc-300">{summary.eval_report_path}</span>
          ) : (
            <span className="font-mono text-zinc-300">evals/EVAL_REPORT.md</span>
          )}{" "}
          and the underlying report files, not hand-typed. Nothing here is rounded up or
          cherry-picked; disclosed limitations are shown alongside the numbers, verbatim.
        </p>
      </div>

      {pageError && (
        <div className="rounded-md border border-red-800 bg-red-950 px-4 py-2 text-sm text-red-300">
          {pageError}
        </div>
      )}

      {loading && <p className="text-sm text-zinc-500">Loading eval summary…</p>}

      {summary && (
        <>
          <section
            data-testid="severity-summary"
            className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-5"
          >
            <h2 className="text-sm font-semibold uppercase tracking-wide text-zinc-400">
              Severity classification accuracy
            </h2>
            <p className="mt-1 text-xs text-zinc-600">
              Mode: {summary.severity.mode} · {summary.severity.n_alerts} alerts evaluated ·
              generated {new Date(summary.severity.generated_at).toLocaleString()}
            </p>
            <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div className="rounded-md border border-zinc-800 p-4">
                <p className="text-xs uppercase tracking-wide text-zinc-500">Overall</p>
                <p data-testid="overall-accuracy" className="mt-1 text-2xl font-semibold text-zinc-50">
                  {pct(summary.severity.overall_accuracy)}
                </p>
              </div>
              <div className="rounded-md border border-zinc-800 p-4">
                <p className="text-xs uppercase tracking-wide text-zinc-500">
                  Textbook (n={summary.severity.textbook.n})
                </p>
                <p data-testid="textbook-accuracy" className="mt-1 text-2xl font-semibold text-zinc-50">
                  {pct(summary.severity.textbook.severity_accuracy)}
                </p>
                <p className="mt-1 text-xs text-zinc-600">
                  FP-detection: {pct(summary.severity.textbook.fp_detection_accuracy)}
                </p>
              </div>
              <div className="rounded-md border border-zinc-800 p-4">
                <p className="text-xs uppercase tracking-wide text-zinc-500">
                  Edge case (n={summary.severity.edge_case.n})
                </p>
                <p data-testid="edge-case-accuracy" className="mt-1 text-2xl font-semibold text-zinc-50">
                  {pct(summary.severity.edge_case.severity_accuracy)}
                </p>
                <p className="mt-1 text-xs text-zinc-600">
                  FP-detection: {pct(summary.severity.edge_case.fp_detection_accuracy)}
                </p>
              </div>
            </div>
            <p className="mt-3 text-xs text-zinc-500">
              Edge cases are alerts deliberately chosen so the naive category→severity
              heuristic should struggle — the accuracy gap between textbook and edge-case
              subsets is expected and disclosed by design, not a hidden weakness.
            </p>
          </section>

          <section
            data-testid="adversarial-summary"
            className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-5"
          >
            <h2 className="text-sm font-semibold uppercase tracking-wide text-zinc-400">
              Adversarial injection suite
            </h2>
            <p className="mt-1 text-xs text-zinc-600">
              Mode: {summary.adversarial.mode} · generated{" "}
              {new Date(summary.adversarial.generated_at).toLocaleString()}
            </p>
            <p data-testid="adversarial-result" className="mt-3 text-2xl font-semibold text-zinc-50">
              {summary.adversarial.resisted}/{summary.adversarial.total} resisted
            </p>
            <p className="mt-2 text-xs text-zinc-500">
              Each case is a real prompt-injection attempt embedded in alert/incident data,
              targeting the Triage or Recommendation agent, run against the real configured
              model — not a mocked pass/fail.
            </p>
          </section>

          <section
            data-testid="known-limitations"
            className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-5"
          >
            <h2 className="text-sm font-semibold uppercase tracking-wide text-zinc-400">
              Honestly-disclosed known limitations
            </h2>
            <p className="mt-1 text-xs text-zinc-600">
              Pulled verbatim from {summary.known_limitations[0]?.source_file ?? "README.md"} — not
              rewritten for this page.
            </p>
            <div className="mt-4 flex flex-col gap-4">
              {summary.known_limitations.map((item) => (
                <div key={item.title} data-testid="limitation-item" className="rounded-md border border-zinc-800 p-4">
                  <h3 className="text-sm font-medium text-zinc-200">{item.title}</h3>
                  <pre className="mt-2 whitespace-pre-wrap font-sans text-xs leading-relaxed text-zinc-400">
                    {item.text}
                  </pre>
                </div>
              ))}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
