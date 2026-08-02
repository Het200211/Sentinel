import type { Severity } from "@/lib/types";

const STYLES: Record<string, string> = {
  low: "bg-emerald-950 text-emerald-300 border-emerald-800",
  medium: "bg-amber-950 text-amber-300 border-amber-800",
  high: "bg-orange-950 text-orange-300 border-orange-800",
  critical: "bg-red-950 text-red-300 border-red-800",
};

export function SeverityBadge({ severity }: { severity: Severity | string | null | undefined }) {
  const key = (severity ?? "").toLowerCase();
  const style = STYLES[key] ?? "bg-zinc-800 text-zinc-300 border-zinc-700";
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium uppercase tracking-wide ${style}`}
    >
      {severity ?? "unknown"}
    </span>
  );
}
