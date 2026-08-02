"use client";

import { useCallback, useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { api, ApiError, API_BASE } from "@/lib/api";
import { SeverityBadge } from "@/components/SeverityBadge";
import type { Alert, AgentRun, IncidentReport, Approval, Incident } from "@/lib/types";

const AGENT_LABELS: Record<string, string> = {
  triage: "Triage Agent",
  enrichment: "Enrichment Agent",
  correlation: "Correlation Agent",
  report_writer: "Report Writer Agent",
  recommendation: "Recommendation Agent",
};

export default function IncidentDetailPage() {
  const params = useParams<{ id: string }>();
  const incidentId = params.id;

  const [incident, setIncident] = useState<Incident | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [runs, setRuns] = useState<AgentRun[]>([]);
  const [report, setReport] = useState<IncidentReport | null>(null);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [decisionBusy, setDecisionBusy] = useState<string | null>(null);
  const [justificationDraft, setJustificationDraft] = useState<Record<string, string>>({});
  const [approverName, setApproverName] = useState("analyst@sentinel.local");

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [incidentData, alertsData, runsData, approvalsData] = await Promise.all([
        api.get<Incident>(`/api/v1/incidents/${incidentId}`),
        api.get<Alert[]>(`/api/v1/incidents/${incidentId}/alerts`),
        api.get<AgentRun[]>(`/api/v1/incidents/${incidentId}/agent-runs`),
        api.get<Approval[]>(`/api/v1/approvals?incident_id=${incidentId}`),
      ]);
      setIncident(incidentData);
      setAlerts(alertsData);
      setRuns(runsData);
      setApprovals(approvalsData);
      try {
        setReport(await api.get<IncidentReport>(`/api/v1/incidents/${incidentId}/report`));
      } catch {
        setReport(null); // report not generated yet — not fatal for the rest of the page
      }
    } catch (err) {
      setError(err instanceof ApiError ? `Failed to load incident (HTTP ${err.status})` : "Failed to load incident");
    } finally {
      setLoading(false);
    }
  }, [incidentId]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      setLoading(true);
      setError(null);
      try {
        const [incidentData, alertsData, runsData, approvalsData] = await Promise.all([
          api.get<Incident>(`/api/v1/incidents/${incidentId}`),
          api.get<Alert[]>(`/api/v1/incidents/${incidentId}/alerts`),
          api.get<AgentRun[]>(`/api/v1/incidents/${incidentId}/agent-runs`),
          api.get<Approval[]>(`/api/v1/approvals?incident_id=${incidentId}`),
        ]);
        if (cancelled) return;
        setIncident(incidentData);
        setAlerts(alertsData);
        setRuns(runsData);
        setApprovals(approvalsData);
        try {
          const reportData = await api.get<IncidentReport>(`/api/v1/incidents/${incidentId}/report`);
          if (!cancelled) setReport(reportData);
        } catch {
          if (!cancelled) setReport(null); // report not generated yet — not fatal for the rest of the page
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof ApiError ? `Failed to load incident (HTTP ${err.status})` : "Failed to load incident");
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [incidentId]);

  function toggle(runId: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(runId)) next.delete(runId);
      else next.add(runId);
      return next;
    });
  }

  async function decide(approvalId: string, decision: "approved" | "rejected") {
    const justification = justificationDraft[approvalId]?.trim();
    if (decision === "rejected" && !justification) {
      setError("A rejection requires justification text (§7.6) — enter a reason before rejecting.");
      return;
    }
    setDecisionBusy(approvalId);
    setError(null);
    try {
      await api.post(`/api/v1/approvals/${approvalId}/decide`, {
        decision,
        approved_by: approverName || "analyst@sentinel.local",
        justification: justification || undefined,
      });
      await load();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? `Decision failed (HTTP ${err.status}): ${JSON.stringify(err.body)}`
          : "Decision failed"
      );
    } finally {
      setDecisionBusy(null);
    }
  }

  if (loading) return <p className="text-zinc-400">Loading incident…</p>;
  if (error && !incident) return <p className="text-red-400">{error}</p>;
  if (!incident) return <p className="text-zinc-400">Incident not found.</p>;

  return (
    <div className="flex flex-col gap-8">
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-2xl font-semibold text-zinc-50">Incident {incident.id.slice(0, 8)}</h1>
          <div className="mt-2 flex items-center gap-3">
            <SeverityBadge severity={incident.severity} />
            <span className="text-sm capitalize text-zinc-400">{incident.status.replace("_", " ")}</span>
            <span className="text-xs text-zinc-600">
              {alerts.length} alert{alerts.length === 1 ? "" : "s"} correlated
            </span>
          </div>
        </div>
        {report && (
          <div className="flex gap-2">
            <a
              href={`${API_BASE}/api/v1/incidents/${incidentId}/export?format=markdown`}
              className="rounded-md border border-zinc-700 px-3 py-1.5 text-sm text-zinc-200 hover:bg-zinc-800"
            >
              Export Markdown
            </a>
            <a
              href={`${API_BASE}/api/v1/incidents/${incidentId}/export?format=pdf`}
              className="rounded-md border border-zinc-700 px-3 py-1.5 text-sm text-zinc-200 hover:bg-zinc-800"
            >
              Export PDF
            </a>
          </div>
        )}
      </div>

      {error && (
        <div className="rounded-md border border-red-800 bg-red-950 px-4 py-2 text-sm text-red-300">{error}</div>
      )}

      {/* Report panel */}
      <section className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-5">
        <h2 className="mb-3 text-lg font-semibold text-zinc-100">Incident Report</h2>
        {!report && <p className="text-sm text-zinc-500">No report has been generated for this incident yet.</p>}
        {report && (
          <div className="flex flex-col gap-4 text-sm text-zinc-300">
            <div>
              <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-zinc-500">Executive summary</h3>
              <p>{report.executive_summary}</p>
            </div>
            <div>
              <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-zinc-500">Timeline</h3>
              <ul className="list-inside list-disc space-y-1">
                {report.timeline.map((entry, i) => (
                  <li key={i}>{entry}</li>
                ))}
              </ul>
            </div>
            <div>
              <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-zinc-500">
                Indicators of compromise
              </h3>
              {report.indicators_of_compromise.length === 0 ? (
                <p className="text-zinc-500">None recorded.</p>
              ) : (
                <table className="w-full text-left text-xs">
                  <tbody className="divide-y divide-zinc-800">
                    {report.indicators_of_compromise.map((ioc, i) => (
                      <tr key={i}>
                        <td className="py-1 pr-4 font-mono text-zinc-200">{ioc.value}</td>
                        <td className="py-1 text-zinc-500">{ioc.ioc_type}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div>
                <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-zinc-500">Impact assessment</h3>
                <p>{report.impact_assessment}</p>
              </div>
              <div>
                <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-zinc-500">
                  Recommended remediation
                </h3>
                <p>{report.recommended_remediation}</p>
              </div>
            </div>
            <div>
              <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-zinc-500">MITRE ATT&amp;CK</h3>
              <div className="flex flex-wrap gap-1.5">
                {report.mitre_attack_mapping.length === 0 && <span className="text-zinc-500">None mapped.</span>}
                {report.mitre_attack_mapping.map((t) => (
                  <span key={t} className="rounded border border-zinc-700 px-1.5 py-0.5 font-mono text-xs text-zinc-300">
                    {t}
                  </span>
                ))}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Approvals / Human Gate panel */}
      <section className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-5">
        <h2 className="mb-3 text-lg font-semibold text-zinc-100">Recommended Actions — Human Approval</h2>
        {approvals.length === 0 && <p className="text-sm text-zinc-500">No recommended action pending yet.</p>}
        <div className="flex flex-col gap-4">
          {approvals.map((approval) => (
            <div key={approval.id} className="rounded-md border border-zinc-800 p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-mono text-sm text-zinc-100">{approval.recommended_action}</p>
                  <p className="text-xs text-zinc-500">requested by {approval.requested_by}</p>
                </div>
                <span
                  className={`rounded-full border px-2.5 py-0.5 text-xs font-medium uppercase ${
                    approval.decision === "pending"
                      ? "border-amber-800 bg-amber-950 text-amber-300"
                      : approval.decision === "approved"
                        ? "border-emerald-800 bg-emerald-950 text-emerald-300"
                        : "border-red-800 bg-red-950 text-red-300"
                  }`}
                >
                  {approval.decision}
                </span>
              </div>
              {approval.decision !== "pending" && (
                <p className="mt-2 text-xs text-zinc-500">
                  Decided by {approval.approved_by} at{" "}
                  {approval.decided_at ? new Date(approval.decided_at).toLocaleString() : "—"}
                  {approval.justification && ` — "${approval.justification}"`}
                </p>
              )}
              {approval.decision === "pending" && (
                <div className="mt-3 flex flex-col gap-2">
                  <input
                    value={approverName}
                    onChange={(e) => setApproverName(e.target.value)}
                    placeholder="Approver identifier"
                    className="rounded-md border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-xs text-zinc-100"
                  />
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
                      Approve
                    </button>
                    <button
                      onClick={() => decide(approval.id, "rejected")}
                      disabled={decisionBusy === approval.id}
                      className="rounded-md bg-red-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-red-700 disabled:opacity-50"
                    >
                      Reject
                    </button>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      </section>

      {/* Agent trace ("glass box") viewer */}
      <section className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-5">
        <h2 className="mb-3 text-lg font-semibold text-zinc-100">Agent Reasoning Trace</h2>
        <div className="flex flex-col gap-2">
          {runs.map((run) => {
            const isOpen = expanded.has(run.id);
            return (
              <div key={run.id} className="rounded-md border border-zinc-800">
                <button
                  onClick={() => toggle(run.id)}
                  className="flex w-full items-center justify-between px-4 py-3 text-left hover:bg-zinc-900"
                >
                  <div className="flex items-center gap-3">
                    <span className="text-sm font-medium text-zinc-100">
                      {AGENT_LABELS[run.agent_name] ?? run.agent_name}
                    </span>
                    <span className="text-xs text-zinc-500">
                      {run.model_version} · {run.latency_ms}ms · {run.tokens_used} tokens
                    </span>
                  </div>
                  <span className="text-xs text-zinc-500">{isOpen ? "▲ collapse" : "▼ expand"}</span>
                </button>
                {isOpen && (
                  <div className="grid grid-cols-2 gap-4 border-t border-zinc-800 px-4 py-3 text-xs">
                    <div>
                      <h4 className="mb-1 font-semibold uppercase tracking-wide text-zinc-500">Input snapshot</h4>
                      <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded bg-zinc-950 p-2 text-zinc-300">
                        {JSON.stringify(run.input_snapshot, null, 2)}
                      </pre>
                    </div>
                    <div>
                      <h4 className="mb-1 font-semibold uppercase tracking-wide text-zinc-500">
                        Validated output
                      </h4>
                      <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded bg-zinc-950 p-2 text-zinc-300">
                        {JSON.stringify(run.output, null, 2)}
                      </pre>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
          {runs.length === 0 && <p className="text-sm text-zinc-500">No agent runs recorded yet.</p>}
        </div>
      </section>

      {/* Alerts in this incident */}
      <section className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-5">
        <h2 className="mb-3 text-lg font-semibold text-zinc-100">Correlated Alerts</h2>
        <div className="flex flex-col gap-2">
          {alerts.map((alert) => (
            <div key={alert.id} className="flex items-center justify-between rounded-md border border-zinc-800 px-4 py-2 text-sm">
              <span className="font-mono text-xs text-zinc-500">{alert.id.slice(0, 8)}</span>
              <span className="text-zinc-300">{alert.source}</span>
              <SeverityBadge severity={alert.severity_raw} />
              <span className="text-zinc-500">{new Date(alert.event_time).toLocaleString()}</span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
