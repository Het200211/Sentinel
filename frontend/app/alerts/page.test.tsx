import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import AlertsPage from "./page";
import type { Alert } from "@/lib/types";

/** Tests for Alert Queue full-text search (Phase 13, step 3). Mocks
 * `global.fetch` directly (same pattern as the Approvals/Guardrails
 * page tests) and stubs `global.WebSocket` with a no-op fake so
 * `useAlertsSocket`'s real-connection attempt doesn't hit the network
 * or throw inside jsdom — the search feature itself is pure
 * client-side filtering over already-loaded alerts, unrelated to the
 * live-update socket.
 */

class FakeWebSocket {
  onmessage: ((event: MessageEvent) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  close() {}
  constructor(_url: string) {}
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const EMPTY_ENTITIES = { ips: [], hosts: [], users: [], hashes: [] };

// Alert A: matches by source/category, no distinctive entity.
const ALERT_SOURCE_MATCH: Alert = {
  id: "alert-source-match",
  source: "crowdstrike-edr",
  raw_payload: { message: "generic malware detection event" },
  event_time: "2026-07-01T00:00:00Z",
  severity_raw: "malware_edr",
  entities: { ...EMPTY_ENTITIES, hosts: ["ws-generic-01"] },
  mitre_technique_guess: [],
  status: "new",
  incident_id: null,
  created_at: "2026-07-01T00:00:00Z",
};

// Alert B: a distinctive IP that appears ONLY in its entities, not in
// its source string or category — proves the search reaches into
// entities, not just source/category.
const ALERT_ENTITY_ONLY_MATCH: Alert = {
  id: "alert-entity-match",
  source: "splunk",
  raw_payload: { message: "outbound connection observed" },
  event_time: "2026-07-01T01:00:00Z",
  severity_raw: "suspicious_outbound",
  entities: { ...EMPTY_ENTITIES, ips: ["203.0.113.77"], hosts: ["ws-finance-09"] },
  mitre_technique_guess: [],
  status: "new",
  incident_id: null,
  created_at: "2026-07-01T01:00:00Z",
};

describe("AlertsPage search", () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("WebSocket", FakeWebSocket);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("shows all alerts with no search query", async () => {
    fetchMock.mockImplementation((url: string) => {
      if (url.includes("/api/v1/alerts")) {
        return Promise.resolve(jsonResponse([ALERT_SOURCE_MATCH, ALERT_ENTITY_ONLY_MATCH]));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<AlertsPage />);

    await waitFor(() => {
      expect(screen.getAllByTestId("alert-row")).toHaveLength(2);
    });
  });

  it("a search term matching only an entity value (not category or source) still returns the right alert", async () => {
    fetchMock.mockImplementation((url: string) => {
      if (url.includes("/api/v1/alerts")) {
        return Promise.resolve(jsonResponse([ALERT_SOURCE_MATCH, ALERT_ENTITY_ONLY_MATCH]));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<AlertsPage />);
    await waitFor(() => {
      expect(screen.getAllByTestId("alert-row")).toHaveLength(2);
    });

    const user = userEvent.setup();
    const searchInput = screen.getByTestId("alert-search-input");
    // "203.0.113.77" appears only inside ALERT_ENTITY_ONLY_MATCH's
    // entities.ips — not in either alert's `source` or `severity_raw`
    // (category) fields.
    await user.type(searchInput, "203.0.113.77");

    await waitFor(() => {
      expect(screen.getAllByTestId("alert-row")).toHaveLength(1);
    });
    expect(screen.getByText("splunk")).toBeInTheDocument();
    expect(screen.queryByText("crowdstrike-edr")).not.toBeInTheDocument();
  });

  it("also matches on category (severity_raw) and source, not just entities", async () => {
    fetchMock.mockImplementation((url: string) => {
      if (url.includes("/api/v1/alerts")) {
        return Promise.resolve(jsonResponse([ALERT_SOURCE_MATCH, ALERT_ENTITY_ONLY_MATCH]));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<AlertsPage />);
    await waitFor(() => {
      expect(screen.getAllByTestId("alert-row")).toHaveLength(2);
    });

    const user = userEvent.setup();
    const searchInput = screen.getByTestId("alert-search-input");
    await user.type(searchInput, "malware_edr");

    await waitFor(() => {
      expect(screen.getAllByTestId("alert-row")).toHaveLength(1);
    });
    expect(screen.getByText("crowdstrike-edr")).toBeInTheDocument();
  });

  it("matches on raw payload content", async () => {
    fetchMock.mockImplementation((url: string) => {
      if (url.includes("/api/v1/alerts")) {
        return Promise.resolve(jsonResponse([ALERT_SOURCE_MATCH, ALERT_ENTITY_ONLY_MATCH]));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<AlertsPage />);
    await waitFor(() => {
      expect(screen.getAllByTestId("alert-row")).toHaveLength(2);
    });

    const user = userEvent.setup();
    const searchInput = screen.getByTestId("alert-search-input");
    await user.type(searchInput, "outbound connection");

    await waitFor(() => {
      expect(screen.getAllByTestId("alert-row")).toHaveLength(1);
    });
    expect(screen.getByText("splunk")).toBeInTheDocument();
  });

  it("shows the no-match empty state when the search matches nothing", async () => {
    fetchMock.mockImplementation((url: string) => {
      if (url.includes("/api/v1/alerts")) {
        return Promise.resolve(jsonResponse([ALERT_SOURCE_MATCH, ALERT_ENTITY_ONLY_MATCH]));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<AlertsPage />);
    await waitFor(() => {
      expect(screen.getAllByTestId("alert-row")).toHaveLength(2);
    });

    const user = userEvent.setup();
    const searchInput = screen.getByTestId("alert-search-input");
    await user.type(searchInput, "no-such-thing-anywhere-xyz");

    await waitFor(() => {
      expect(screen.queryAllByTestId("alert-row")).toHaveLength(0);
    });
    expect(screen.getByText(/No alerts match the current filters/)).toBeInTheDocument();
  });
});
