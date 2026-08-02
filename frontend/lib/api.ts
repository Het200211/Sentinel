/** Thin fetch wrapper for the Sentinel backend API. All calls are
 * client-side (this whole frontend is a "use client" SPA-style app
 * talking to FastAPI directly over CORS) — no server-side proxy layer,
 * which keeps the demo simple at the cost of exposing the API base URL
 * to the browser (fine for a localhost portfolio demo; noted as a
 * known limitation for anything beyond that).
 */
export const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

export const WS_BASE = API_BASE.replace(/^http/, "ws");

export class ApiError extends Error {
  status: number;
  body: unknown;
  constructor(status: number, body: unknown) {
    super(`API request failed with status ${status}`);
    this.status = status;
    this.body = body;
  }
}

/** Turns a FastAPI error response body into a human-readable string.
 * Handles both shapes actually returned by this backend: a plain string
 * `detail` (from a manually-raised `HTTPException`, e.g. 404/409/422 from
 * route handlers) and a list of Pydantic error objects (FastAPI's
 * automatic 422 for request-body/model_validator failures, e.g. the
 * Approval "justification required on rejection" check — §7.6). Used so
 * a real backend validation error is always shown to the analyst
 * verbatim, never silently swallowed.
 */
export function formatApiErrorDetail(body: unknown, fallback = "Request failed."): string {
  if (body && typeof body === "object" && "detail" in (body as Record<string, unknown>)) {
    const detail = (body as { detail: unknown }).detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      const messages = detail
        .map((entry) => {
          if (entry && typeof entry === "object" && "msg" in (entry as Record<string, unknown>)) {
            return String((entry as { msg: unknown }).msg).replace(/^Value error,\s*/, "");
          }
          return null;
        })
        .filter((m): m is string => Boolean(m));
      if (messages.length > 0) return messages.join("; ");
    }
  }
  return fallback;
}


async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) {
    let body: unknown = null;
    try {
      body = await res.json();
    } catch {
      // response had no JSON body; leave body as null
    }
    throw new ApiError(res.status, body);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

export const api = {
  get: <T,>(path: string) => request<T>(path),
  post: <T,>(path: string, body?: unknown) =>
    request<T>(path, { method: "POST", body: body ? JSON.stringify(body) : undefined }),
  patch: <T,>(path: string, body?: unknown) =>
    request<T>(path, { method: "PATCH", body: body ? JSON.stringify(body) : undefined }),
  del: <T,>(path: string) => request<T>(path, { method: "DELETE" }),
};
