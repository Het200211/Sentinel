"use client";

import { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api, ApiError } from "@/lib/api";
import type { DashboardStats } from "@/lib/types";

const SEVERITY_COLORS: Record<string, string> = {
  low: "#34d399",
  medium: "#fbbf24",
  high: "#fb923c",
  critical: "#f87171",
};

function StatCard({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-5">
      <p className="text-xs font-medium uppercase tracking-wide text-zinc-500">{label}</p>
      <p className="mt-2 text-2xl font-semibold text-zinc-50">{value}</p>
      {hint && <p className="mt-1 text-xs text-zinc-500">{hint}</p>}
    </div>
  );
}

export default function DashboardPage() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .get<DashboardStats>("/api/v1/dashboard/stats")
      .then(setStats)
      .catch((err) =>
        setError(err instanceof ApiError ? `Failed to load stats (HTTP ${err.status})` : "Failed to load stats")
      );
  }, []);

  if (error) return <p className="text-red-400">{error}</p>;
  if (!stats) return <p className="text-zinc-400">Loading dashboard…</p>;

  const severityData = Object.entries(stats.severity_distribution).map(([severity, count]) => ({
    severity,
    count,
  }));

  const mttt = stats.mean_time_to_triage_seconds;
  const mtttLabel =
    mttt === null
      ? "—"
      : mttt < 60
        ? `${mttt.toFixed(0)}s`
        : mttt < 3600
          ? `${(mttt / 60).toFixed(1)}m`
          : `${(mttt / 3600).toFixed(1)}h`;

  return (
    <div className="flex flex-col gap-8">
      <h1 className="text-2xl font-semibold text-zinc-50">Dashboard</h1>

      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <StatCard label="Total alerts" value={String(stats.total_alerts)} />
        <StatCard label="Mean time-to-triage" value={mtttLabel} hint="alert created → triage complete" />
        <StatCard
          label="False-positive rate"
          value={stats.false_positive_rate === null ? "—" : `${(stats.false_positive_rate * 100).toFixed(1)}%`}
          hint="per Triage Agent's own assessment"
        />
        <StatCard
          label="Top attacked asset"
          value={stats.top_attacked_assets[0]?.asset ?? "—"}
          hint={stats.top_attacked_assets[0] ? `${stats.top_attacked_assets[0].count} alerts` : undefined}
        />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-5">
          <h2 className="mb-4 text-sm font-semibold uppercase tracking-wide text-zinc-400">
            Alert volume over time
          </h2>
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={stats.alert_volume_by_day}>
              <CartesianGrid strokeDasharray="3 3" stroke="#27272a" />
              <XAxis dataKey="date" tick={{ fill: "#a1a1aa", fontSize: 11 }} />
              <YAxis tick={{ fill: "#a1a1aa", fontSize: 11 }} allowDecimals={false} />
              <Tooltip contentStyle={{ background: "#18181b", border: "1px solid #3f3f46" }} />
              <Bar dataKey="count" fill="#38bdf8" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-5">
          <h2 className="mb-4 text-sm font-semibold uppercase tracking-wide text-zinc-400">
            Severity distribution
          </h2>
          <ResponsiveContainer width="100%" height={260}>
            <PieChart>
              <Pie data={severityData} dataKey="count" nameKey="severity" innerRadius={50} outerRadius={90}>
                {severityData.map((entry) => (
                  <Cell key={entry.severity} fill={SEVERITY_COLORS[entry.severity] ?? "#71717a"} />
                ))}
              </Pie>
              <Tooltip contentStyle={{ background: "#18181b", border: "1px solid #3f3f46" }} />
            </PieChart>
          </ResponsiveContainer>
          <div className="mt-2 flex flex-wrap justify-center gap-3 text-xs text-zinc-400">
            {severityData.map((entry) => (
              <span key={entry.severity} className="flex items-center gap-1.5">
                <span
                  className="h-2.5 w-2.5 rounded-full"
                  style={{ background: SEVERITY_COLORS[entry.severity] ?? "#71717a" }}
                />
                {entry.severity} ({entry.count})
              </span>
            ))}
          </div>
        </div>
      </div>

      <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-5">
        <h2 className="mb-4 text-sm font-semibold uppercase tracking-wide text-zinc-400">Top attacked assets</h2>
        <div className="flex flex-col gap-2">
          {stats.top_attacked_assets.length === 0 && <p className="text-sm text-zinc-500">No data yet.</p>}
          {stats.top_attacked_assets.map((asset) => (
            <div key={asset.asset} className="flex items-center justify-between text-sm">
              <span className="font-mono text-zinc-300">{asset.asset}</span>
              <span className="text-zinc-500">{asset.count} alerts</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
