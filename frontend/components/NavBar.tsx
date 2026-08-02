"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { Approval } from "@/lib/types";

const STATIC_LINKS = [
  { href: "/alerts", label: "Alert Queue" },
  { href: "/dashboard", label: "Dashboard" },
];

/** Dispatched by the Approvals page (`app/approvals/page.tsx`) right
 * after a decision round-trips successfully, so this badge updates
 * immediately instead of waiting for the next poll interval. Polling
 * still runs on its own as a fallback (e.g. a decision made from the
 * Incident Detail page's own approve/reject panel, which doesn't know
 * about this event). */
export const APPROVALS_CHANGED_EVENT = "sentinel:approvals-changed";

async function fetchPendingCount(): Promise<number | null> {
  try {
    const pending = await api.get<Approval[]>("/api/v1/approvals?status=pending&limit=500");
    return pending.length;
  } catch {
    // Don't let a transient backend hiccup crash the whole nav bar —
    // just fall back to an un-badged label until the next refresh.
    return null;
  }
}

export function NavBar() {
  const pathname = usePathname();
  const [pendingCount, setPendingCount] = useState<number | null>(null);

  useEffect(() => {
    let cancelled = false;
    async function refresh() {
      const count = await fetchPendingCount();
      if (!cancelled) setPendingCount(count);
    }
    refresh();
    const interval = setInterval(refresh, 10000);
    window.addEventListener(APPROVALS_CHANGED_EVENT, refresh);
    return () => {
      cancelled = true;
      clearInterval(interval);
      window.removeEventListener(APPROVALS_CHANGED_EVENT, refresh);
    };
  }, []);

  const links = [
    ...STATIC_LINKS,
    {
      href: "/approvals",
      label: pendingCount ? `Approvals (${pendingCount})` : "Approvals",
    },
    { href: "/guardrails", label: "Guardrails" },
  ];

  return (
    <header className="border-b border-zinc-800 bg-zinc-950">
      <div className="mx-auto flex max-w-7xl items-center gap-8 px-6 py-4">
        <Link href="/alerts" className="text-lg font-semibold tracking-tight text-zinc-50">
          🛡️ Sentinel
        </Link>
        <nav className="flex gap-1">
          {links.map((link) => {
            const active = pathname?.startsWith(link.href);
            return (
              <Link
                key={link.href}
                href={link.href}
                className={`rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
                  active
                    ? "bg-zinc-800 text-zinc-50"
                    : "text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200"
                }`}
              >
                {link.label}
              </Link>
            );
          })}
        </nav>
      </div>
    </header>
  );
}
