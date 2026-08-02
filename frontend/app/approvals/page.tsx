"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { api, ApiError, formatApiErrorDetail } from "@/lib/api";
import { APPROVALS_CHANGED_EVENT } from "@/components/NavBar";
import type { AgentRun, Approval } from "@/lib/types";

const ACTION_LABELS: Record<string, string> = {
  isolate_host: "Isolate host",
  disable_user_account: "Disable user account",
  block_ip_at_firewall: "Block IP at firewall",
  force_password_reset: "Force password reset",
  escalate_to_tier2: "Escalate to Tier 2",
  no_action_false_positive: "No action (false positive)",
};

/** Pulls the Recommendation Agent's own stated `reasoning` (§7.5) for
 * each pending approval by fetching the agent-run history for every
 * incident represented in the pending list, and taking that incident's
 * most recent `recommendation` agent run. This reuses the existing
 * `/api/v1/incidents/{id}/agent-runs` endpoint (already used by the
 * Incident Detail page) rather than adding a new backend field —
 * per the instruction to only add a new *read* endpoint if strictly
 * necessary, and this isn't. */
async function fetchReasoningByApproval(pending: Approval[]): Promise<Record<string, string>> {
  const uniqueIncidentIds = Array.from(new Set(pending.map((a) => a.incident_id)));
  const runsByIncident = await Promise.all(
    uniqueIncidentIds.map(async (incidentId) => {
      try {
        return await api.get<AgentRun[]>(`/api/v1/incidents/${incidentId}/agent-runs`);
      } catch {
        return [] as AgentRun[];
      }
    })
  );

  const reasoningByIncident: Record<string, string> = {};
  uniqueIncidentIds.forEach((incidentId, idx) => {
    const recommendationRuns = (runsByIncident[idx] ?? [])
      .filter((run) => run.agent_name === "recommendation")
      .sort((a, b) => (a.started_at < b.started_at ? 1 : -1));
    const latest = recommendationRuns[0];
    const reasoning = latest?.output?.reasoning;
    reasoningByIncident[incidentId] =
      typeof reasoning === "string" && reasoning.trim().length > 0
        ? reasoning
        : "Reasoning unavailable — no recommendation agent run found for this incident.";
  });

  const reasoningByApproval: Record<string, string> = {};
  for (const approval of pending) {
    reasoningByApproval[approval.id] = reasoningByIncident[approval.incident_id];
  }
  return reasoningByApproval;
}

export default function ApprovalsPage() {
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [reasoning, setReasoning] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [pageError, setPageError] = useState<string | null>(null);
  const [rowErrors, setRowErrors] = useState<Record<string, string>>({});
  const [decisionBusy, setDecisionBusy] = useState<string | null>(null);
  const [justificationDraft, setJustificationDraft] = useState<Record<string, string>>({});
  const [approverName, setApproverName] = useState("analyst@sentinel.local");

  const load = useCallback(async () => {
    setLoading(true);
    setPageError(null);
    try {
      const pending = await api.get<Approval[]>("/api/v1/approvals?status=pending&limit=200");
      setApprovals(pending);
      setReasoning(await fetchReasoningByApproval(pending));
    } catch (err) {
      setPageError(
        err instanceof ApiError
          ? `Failed to load approvals (HTTP ${err.status})`
          : "Failed to load approvals"
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function decide(approvalId: string, decision: "approved" | "rejected") {
    setDecisionBusy(approvalId);
    setRowErrors((prev) => ({ ...prev, [approvalId]: "" }));
    try {
      const justification = justificationDraft[approvalId]?.trim();
      // Deliberately does NOT pre-block the request client-side when
      // justification is empty on a rejection — the backend's own
      // validation (Approval.decide, §7.6) is the source of truth, and
      // its real 422 is surfaced below verbatim rather than short-
      // circuited by a client-only guess at the same rule.
      await api.post(`/api/v1/approvals/${approvalId}/decide`, {
        decision,
        approved_by: approverName || "analyst@sentinel.local",
        justification: justification || undefined,
      });
      // Re-fetch real backend state rather than optimistically removing
      // the row client-side — confirms the decision actually persisted.
      await load();
      window.dispatchEvent(new Event(APPROVALS_CHANGED_EVENT));
    } catch (err) {
      setRowErrors((prev) => ({
        ...prev,
        [approvalId]:
          err instanceof ApiError
            ? formatApiErrorDetail(err.body, `Decision failed (HTTP ${err.status}).`)
            : "Decision failed.",
      }));
    } finally {
      setDecisionBusy(null);
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold text-zinc-50">Approval Queue</h1>
        <p className="mt-1 text-sm text-zinc-400">
          {loading ? "Loading…" : `${approvals.length} pending approval${approvals.length === 1 ? "" : "s"}`}
        </p>
      </div>

      {pageError && (
        <div className="rounded-md border border-red-800 bg-red-950 px-4 py-2 text-sm text-red-300">
          {pageError}
        </div>
      )}

      <div className="flex flex-col gap-2 rounded-lg border border-zinc-800 bg-zinc-900/40 p-4">
        <label className="text-xs font-medium uppercase tracking-wide text-zinc-500">
          Approver identifier (applied to every decision below)
        </label>
        <input
          value={approverName}
          onChange={(e) => setApproverName(e.target.value)}
          className="w-72 rounded-md border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 text-sm text-zinc-100"
        />
      </div>

      {loading && <p className="text-sm text-zinc-500">Loading approval queue…</p>}
      {!loading && approvals.length === 0 && !pageError && (
        <p className="text-sm text-zinc-500">No pending approvals right now.</p>
      )}

      <div className="flex flex-col gap-4">
        {approvals.map((approval) => (
          <div key={approval.id} data-testid="approval-row" className="rounded-lg border border-zinc-800 p-5">
            <div className="flex items-start justify-between gap-4">
              <div>
                <p className="font-mono text-sm font-medium text-zinc-100">
                  {ACTION_LABELS[approval.recommended_action] ?? approval.recommended_action}
                </p>
                <Link
                  href={`/incidents/${approval.incident_id}`}
                  className="mt-1 inline-block text-xs text-sky-400 hover:underline"
                >
                  view incident {approval.incident_id.slice(0, 8)}
                </Link>
                <p className="mt-1 text-xs text-zinc-600">
                  requested {new Date(approval.created_at).toLocaleString()}
                </p>
              </div>
              <span className="rounded-full border border-amber-800 bg-amber-950 px-2.5 py-0.5 text-xs font-medium uppercase text-amber-300">
                pending
              </span>
            </div>

            <div className="mt-3 rounded-md border border-zinc-800 bg-zinc-950 p-3">
              <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-zinc-500">
                Recommendation Agent reasoning
              </h3>
              <p className="text-sm text-zinc-300">
                {reasoning[approval.id] ?? "Loading reasoning…"}
              </p>
            </div>

            {rowErrors[approval.id] && (
              <div
                data-testid={`row-error-${approval.id}`}
                className="mt-3 rounded-md border border-red-800 bg-red-950 px-3 py-2 text-xs text-red-300"
              >
                {rowErrors[approval.id]}
              </div>
            )}

            <div className="mt-3 flex flex-col gap-2">
              <textarea
                value={justificationDraft[approval.id] ?? ""}
                onChange={(e) =>
                  setJustificationDraft((prev) => ({ ...prev, [approval.id]: e.target.value }))
                }
                placeholder="Justification (required if rejecting, §7.6)"
                rows={2}
                className="rounded-md border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600"
              />
              <div className="flex gap-2">
                <button
                  onClick={() => decide(approval.id, "approved")}
                  disabled={decisionBusy === approval.id}
                  className="rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-600 disabled:opacity-50"
                >
                  {decisionBusy === approval.id ? "Working…" : "Approve"}
                </button>
                <button
                  onClick={() => decide(approval.id, "rejected")}
                  disabled={decisionBusy === approval.id}
                  className="rounded-md bg-red-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-red-700 disabled:opacity-50"
                >
                  {decisionBusy === approval.id ? "Working…" : "Reject"}
                </button>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
