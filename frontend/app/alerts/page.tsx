"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { api, ApiError } from "@/lib/api";
import { useAlertsSocket } from "@/lib/useAlertsSocket";
import { SeverityBadge } from "@/components/SeverityBadge";
import type { Alert } from "@/lib/types";

const STATUS_OPTIONS = ["all", "new", "enriching", "triaged", "correlated", "closed"] as const;

/** Full-text search over an alert's source, category (`severity_raw` —
 * the source-provided category string like "brute_force"/"malware_edr",
 * predating the Triage agent's own severity classification), entities
 * (IPs/hosts/users/hashes), and raw payload content. This *extends* the
 * pre-existing "filter by source" input (which only ever checked
 * `alert.source`) rather than adding a second, redundant search box —
 * confirmed by reading the prior implementation before changing it. */
function alertMatchesSearch(alert: Alert, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;

  if (alert.source.toLowerCase().includes(q)) return true;
  if ((alert.severity_raw ?? "").toLowerCase().includes(q)) return true;

  const entityValues = [
    ...alert.entities.ips,
    ...alert.entities.hosts,
    ...alert.entities.users,
    ...alert.entities.hashes,
  ];
  if (entityValues.some((value) => value.toLowerCase().includes(q))) return true;

  try {
    if (JSON.stringify(alert.raw_payload).toLowerCase().includes(q)) return true;
  } catch {
    // raw_payload should always be JSON-serializable (it came from a
    // JSON API response), but don't let a pathological value crash the
    // whole search — just fall through to "no match" on this alert.
  }

  return false;
}

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<(typeof STATUS_OPTIONS)[number]>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [live, setLive] = useState(false);
  const [generating, setGenerating] = useState(false);

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.get<Alert[]>("/api/v1/alerts?limit=200");
      setAlerts(data);
    } catch (err) {
      setError(err instanceof ApiError ? `Failed to load alerts (HTTP ${err.status})` : "Failed to load alerts");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      setLoading(true);
      setError(null);
      try {
        const data = await api.get<Alert[]>("/api/v1/alerts?limit=200");
        if (!cancelled) setAlerts(data);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof ApiError ? `Failed to load alerts (HTTP ${err.status})` : "Failed to load alerts");
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  // Live updates (§9): new alerts pushed over /ws/alerts get prepended
  // without a full page refetch, and flash briefly via the `live` flag
  // driven by useAlertsSocket's onAlert callback below.
  useAlertsSocket((alert) => {
    setAlerts((prev) => {
      if (prev.some((a) => a.id === alert.id)) return prev;
      return [alert, ...prev];
    });
    setLive(true);
    setTimeout(() => setLive(false), 1500);
  });

  const filtered = useMemo(() => {
    return alerts.filter((a) => {
      if (statusFilter !== "all" && a.status !== statusFilter) return false;
      if (!alertMatchesSearch(a, searchQuery)) return false;
      return true;
    });
  }, [alerts, statusFilter, searchQuery]);

  async function generateDemoAlerts() {
    setGenerating(true);
    try {
      await api.post("/api/v1/generator/run?count=5");
      await loadAlerts();
    } catch {
      setError("Failed to generate demo alerts");
    } finally {
      setGenerating(false);
    }
  }

  async function runPipeline(alertId: string) {
    try {
      await api.post(`/api/v1/alerts/${alertId}/run-pipeline`);
      await loadAlerts();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? `Pipeline run failed (HTTP ${err.status}): ${JSON.stringify(err.body)}`
          : "Pipeline run failed"
      );
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold text-zinc-50">Alert Queue</h1>
          <p className="mt-1 text-sm text-zinc-400">
            {filtered.length} of {alerts.length} alerts
            {live && <span className="ml-2 text-emerald-400">● live update</span>}
          </p>
        </div>
        <button
          onClick={generateDemoAlerts}
          disabled={generating}
          className="rounded-md bg-zinc-100 px-4 py-2 text-sm font-medium text-zinc-900 hover:bg-white disabled:opacity-50"
        >
          {generating ? "Generating…" : "Generate demo alerts"}
        </button>
      </div>

      <div className="flex flex-wrap gap-3">
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value as (typeof STATUS_OPTIONS)[number])}
          className="rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-100"
        >
          {STATUS_OPTIONS.map((s) => (
            <option key={s} value={s}>
              {s === "all" ? "All statuses" : s}
            </option>
          ))}
        </select>
        <input
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          placeholder="Search alerts (source, category, IPs, hosts, users, hashes, payload)…"
          data-testid="alert-search-input"
          className="w-96 rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-100 placeholder:text-zinc-500"
        />
      </div>

      {error && (
        <div className="rounded-md border border-red-800 bg-red-950 px-4 py-2 text-sm text-red-300">{error}</div>
      )}

      <div className="overflow-hidden rounded-lg border border-zinc-800">
        <table className="w-full text-left text-sm">
          <thead className="bg-zinc-900 text-xs uppercase tracking-wide text-zinc-400">
            <tr>
              <th className="px-4 py-3">Event time</th>
              <th className="px-4 py-3">Source</th>
              <th className="px-4 py-3">Category</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Entities</th>
              <th className="px-4 py-3">Incident</th>
              <th className="px-4 py-3" />
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800">
            {loading && (
              <tr>
                <td colSpan={7} className="px-4 py-6 text-center text-zinc-500">
                  Loading alerts…
                </td>
              </tr>
            )}
            {!loading && filtered.length === 0 && (
              <tr>
                <td colSpan={7} className="px-4 py-6 text-center text-zinc-500">
                  No alerts match the current filters. Try generating demo alerts.
                </td>
              </tr>
            )}
            {filtered.map((alert) => (
              <tr key={alert.id} data-testid="alert-row" className="hover:bg-zinc-900/50">
                <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-zinc-400">
                  {new Date(alert.event_time).toLocaleString()}
                </td>
                <td className="px-4 py-3 text-zinc-200">{alert.source}</td>
                <td className="px-4 py-3">
                  <SeverityBadge severity={alert.severity_raw} />
                </td>
                <td className="px-4 py-3 capitalize text-zinc-300">{alert.status}</td>
                <td className="px-4 py-3 text-xs text-zinc-400">
                  {[...alert.entities.hosts, ...alert.entities.ips].slice(0, 2).join(", ") || "—"}
                </td>
                <td className="px-4 py-3">
                  {alert.incident_id ? (
                    <Link href={`/incidents/${alert.incident_id}`} className="text-sm text-sky-400 hover:underline">
                      view incident
                    </Link>
                  ) : (
                    <span className="text-xs text-zinc-600">none yet</span>
                  )}
                </td>
                <td className="px-4 py-3 text-right">
                  {alert.status === "new" && (
                    <button
                      onClick={() => runPipeline(alert.id)}
                      className="rounded-md border border-zinc-700 px-2.5 py-1 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
                    >
                      Run pipeline
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
