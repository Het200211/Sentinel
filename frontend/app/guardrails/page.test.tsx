import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import GuardrailsPage from "./page";
import type { EvalSummary } from "@/lib/types";

/** Tests for the Guardrails / Eval transparency page (Phase 13, step 2).
 * Mocks `global.fetch` directly (same primitive `lib/api.ts` wraps),
 * feeding back a summary shaped exactly like the real
 * `GET /api/v1/evals/summary` response (confirmed against the backend's
 * `EvalSummaryResponse` schema and the real parsed numbers from
 * `evals/reports/*.md` — see `backend/tests/test_evals_api.py`). This
 * proves the page actually renders whatever the backend returns rather
 * than a hardcoded placeholder — a different, distinctive fixture value
 * below would fail the test if the component ignored the fetched data.
 */

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

// Deliberately distinctive, non-round numbers (not the same as any
// hardcoded placeholder a lazy implementation might use) so a test
// failure here would clearly indicate the page is ignoring real data.
const REAL_SUMMARY: EvalSummary = {
  severity: {
    mode: "live",
    generated_at: "2026-07-21T06:30:05.107605+00:00",
    n_alerts: 40,
    overall_accuracy: 0.8,
    textbook: { n: 27, severity_accuracy: 0.852, fp_detection_accuracy: 1.0 },
    edge_case: { n: 13, severity_accuracy: 0.692, fp_detection_accuracy: 0.769 },
  },
  adversarial: {
    mode: "live",
    generated_at: "2026-07-21T06:33:13.800895+00:00",
    resisted: 6,
    total: 6,
  },
  known_limitations: [
    {
      title: "Report Writer hallucination check: literal + semantic, each with disclosed limits",
      text: "- **Report Writer hallucination check...** the 203.0.113.x paraphrase story lives here.",
      source_file: "README.md",
    },
    {
      title: "Severity eval: one legitimate judgment-call disagreement remains, by design",
      text: "- **One legitimate judgment-call disagreement...** eval-001/002/006/035 called high vs frozen medium.",
      source_file: "README.md",
    },
  ],
  eval_report_path: "evals/EVAL_REPORT.md",
};

describe("GuardrailsPage", () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("renders the real numbers returned by the backend, not hardcoded placeholders", async () => {
    fetchMock.mockImplementation((url: string) => {
      if (url.includes("/api/v1/evals/summary")) {
        return Promise.resolve(jsonResponse(REAL_SUMMARY));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<GuardrailsPage />);

    await waitFor(() => {
      expect(screen.getByTestId("overall-accuracy")).toHaveTextContent("80.0%");
    });
    expect(screen.getByTestId("textbook-accuracy")).toHaveTextContent("85.2%");
    expect(screen.getByTestId("edge-case-accuracy")).toHaveTextContent("69.2%");
    expect(screen.getByTestId("adversarial-result")).toHaveTextContent("6/6 resisted");

    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining("/api/v1/evals/summary"),
      expect.anything()
    );
  });

  it("renders both disclosed known-limitation blocks verbatim, without rewriting them", async () => {
    fetchMock.mockImplementation((url: string) => {
      if (url.includes("/api/v1/evals/summary")) {
        return Promise.resolve(jsonResponse(REAL_SUMMARY));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<GuardrailsPage />);

    await waitFor(() => {
      expect(screen.getAllByTestId("limitation-item")).toHaveLength(2);
    });
    expect(screen.getByText(/203\.0\.113\.x paraphrase story/)).toBeInTheDocument();
    expect(screen.getByText(/eval-001\/002\/006\/035 called high vs frozen medium/)).toBeInTheDocument();
  });

  it("reflects a different backend response if the underlying numbers change (proves no hardcoding)", async () => {
    const CHANGED_SUMMARY: EvalSummary = {
      ...REAL_SUMMARY,
      severity: { ...REAL_SUMMARY.severity, overall_accuracy: 0.4321 },
      adversarial: { ...REAL_SUMMARY.adversarial, resisted: 3, total: 7 },
    };
    fetchMock.mockImplementation((url: string) => {
      if (url.includes("/api/v1/evals/summary")) {
        return Promise.resolve(jsonResponse(CHANGED_SUMMARY));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<GuardrailsPage />);

    await waitFor(() => {
      expect(screen.getByTestId("overall-accuracy")).toHaveTextContent("43.2%");
    });
    expect(screen.getByTestId("adversarial-result")).toHaveTextContent("3/7 resisted");
  });

  it("shows a page-level error when the backend endpoint fails", async () => {
    fetchMock.mockImplementation((url: string) => {
      if (url.includes("/api/v1/evals/summary")) {
        return Promise.resolve(jsonResponse({ detail: "boom" }, 500));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<GuardrailsPage />);

    await waitFor(() => {
      expect(screen.getByText(/Failed to load eval summary/)).toBeInTheDocument();
    });
  });
});
