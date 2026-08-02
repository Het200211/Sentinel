import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import ApprovalsPage from "./page";
import type { Approval, AgentRun } from "@/lib/types";

/** Tests for the Approval Queue page (Phase 13, step 1). Mocks
 * `global.fetch` directly (the same low-level primitive `lib/api.ts`
 * wraps) so these exercise the real `api.get`/`api.post` request/error
 * handling code, not a mocked-away version of it — including the real
 * FastAPI 422 error-body shape for the empty-justification rejection
 * case (§7.6).
 */

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const PENDING_APPROVAL: Approval = {
  id: "appr-1",
  incident_id: "incident-1",
  recommended_action: "block_ip_at_firewall",
  requested_by: "recommendation_agent",
  approved_by: null,
  decision: "pending",
  justification: null,
  created_at: "2026-07-01T00:00:00Z",
  decided_at: null,
};

const OTHER_PENDING_APPROVAL: Approval = {
  ...PENDING_APPROVAL,
  id: "appr-2",
  incident_id: "incident-2",
};

const RECOMMENDATION_RUN: AgentRun = {
  id: "run-1",
  incident_id: "incident-1",
  agent_name: "recommendation",
  input_snapshot: {},
  output: { reasoning: "Repeated failed logins from a known-malicious IP warrant blocking it." },
  tokens_used: 100,
  latency_ms: 50,
  model_version: "mock",
  started_at: "2026-07-01T00:00:00Z",
  ended_at: "2026-07-01T00:00:01Z",
};

describe("ApprovalsPage", () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("only shows pending approvals (not approved/rejected ones)", async () => {
    fetchMock.mockImplementation((url: string) => {
      if (url.includes("/api/v1/approvals?status=pending")) {
        return Promise.resolve(jsonResponse([PENDING_APPROVAL]));
      }
      if (url.includes("/agent-runs")) {
        return Promise.resolve(jsonResponse([RECOMMENDATION_RUN]));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<ApprovalsPage />);

    await waitFor(() => {
      expect(screen.getAllByTestId("approval-row")).toHaveLength(1);
    });
    expect(screen.getByText("Block IP at firewall")).toBeInTheDocument();
    expect(screen.getByText(/Repeated failed logins/)).toBeInTheDocument();

    // Confirms the request that fetched the list actually asked the
    // backend to filter server-side by status=pending, rather than
    // fetching everything and filtering only in the browser.
    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining("/api/v1/approvals?status=pending"),
      expect.anything()
    );
  });

  it("removes a decided item from the list after a real API call, and refetches to confirm", async () => {
    let listCallCount = 0;
    fetchMock.mockImplementation((url: string, init?: RequestInit) => {
      if (url.includes("/api/v1/approvals?status=pending")) {
        listCallCount += 1;
        // First call: one pending approval. After the decide call
        // below, the second (re-fetch) call reflects the real backend
        // state with that approval now gone.
        return Promise.resolve(jsonResponse(listCallCount === 1 ? [PENDING_APPROVAL] : []));
      }
      if (url.includes("/agent-runs")) {
        return Promise.resolve(jsonResponse([RECOMMENDATION_RUN]));
      }
      if (url.endsWith("/decide") && init?.method === "POST") {
        return Promise.resolve(
          jsonResponse({ ...PENDING_APPROVAL, decision: "approved", approved_by: "analyst@sentinel.local" })
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<ApprovalsPage />);
    await waitFor(() => expect(screen.getAllByTestId("approval-row")).toHaveLength(1));

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Approve" }));

    await waitFor(() => {
      expect(screen.queryAllByTestId("approval-row")).toHaveLength(0);
    });
    expect(screen.getByText("No pending approvals right now.")).toBeInTheDocument();
    // Two list fetches: initial load + the post-decision re-fetch —
    // proves this is a real confirmed re-fetch, not a client-only
    // optimistic removal.
    expect(listCallCount).toBe(2);
  });

  it("surfaces the backend's real 422 error for an empty-justification rejection", async () => {
    fetchMock.mockImplementation((url: string, init?: RequestInit) => {
      if (url.includes("/api/v1/approvals?status=pending")) {
        return Promise.resolve(jsonResponse([PENDING_APPROVAL]));
      }
      if (url.includes("/agent-runs")) {
        return Promise.resolve(jsonResponse([RECOMMENDATION_RUN]));
      }
      if (url.endsWith("/decide") && init?.method === "POST") {
        // Real shape returned by FastAPI's automatic 422 for a
        // model_validator failure (verified against the live backend).
        return Promise.resolve(
          jsonResponse(
            {
              detail: [
                {
                  type: "value_error",
                  loc: ["body"],
                  msg: "Value error, justification is required and must be non-empty when decision == 'rejected' (§7.6).",
                  input: { decision: "rejected", approved_by: "analyst@sentinel.local" },
                },
              ],
            },
            422
          )
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<ApprovalsPage />);
    await waitFor(() => expect(screen.getAllByTestId("approval-row")).toHaveLength(1));

    const user = userEvent.setup();
    // No justification typed — click Reject directly, letting the
    // real backend validation reject it rather than a client-side guard.
    await user.click(screen.getByRole("button", { name: "Reject" }));

    await waitFor(() => {
      expect(screen.getByTestId(`row-error-${PENDING_APPROVAL.id}`)).toBeInTheDocument();
    });
    expect(
      within(screen.getByTestId(`row-error-${PENDING_APPROVAL.id}`)).getByText(
        /justification is required and must be non-empty when decision == 'rejected'/
      )
    ).toBeInTheDocument();
    // The row must still be present (not silently dropped) since the
    // decision was rejected by the backend, not actually applied.
    expect(screen.getAllByTestId("approval-row")).toHaveLength(1);
  });
});
