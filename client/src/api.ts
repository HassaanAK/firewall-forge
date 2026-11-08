/**
 * Thin API client. The session lives in an httpOnly cookie the browser sends automatically;
 * the CSRF token is kept in memory and echoed on every state-changing request.
 */

export type Role = "admin" | "operator" | "viewer";
export interface User {
  id: string;
  username: string;
  role: Role;
}

export interface Finding {
  code: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  ruleId: string;
  relatedRuleId?: string;
  relatedRuleIds?: string[];
  message: string;
  recommendation: string;
}

/** A finding flattened for the report: rule name resolved, related rules collapsed. */
export interface ReportFinding {
  code: string;
  severity: Finding["severity"];
  ruleId: string;
  ruleName: string;
  relatedRuleIds: string[];
  message: string;
  recommendation: string;
}

/** Structured report returned by GET /policies/:id/report (no format). */
export interface PolicyReport {
  schema: string;
  engineVersion: string;
  generatedAt: string;
  policy: { policyId?: string; name: string; version: number; defaultAction: string; ruleCount: number; enabledCount: number; disabledCount: number };
  summary: Record<Finding["severity"], number>;
  totalFindings: number;
  thresholds: { broadPrefix: number; widePortCount: number };
  findings: ReportFinding[];
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public details?: { path: string; message: string }[],
  ) {
    super(message);
  }
}

let csrfToken = "";
export const setCsrf = (t: string) => {
  csrfToken = t;
};

export async function api<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  // State-changing requests always carry a JSON body. A browser sends
  // "Content-Length: 0" with no Content-Type for an empty POST, and the server's
  // JSON-only check rejects that with 415. That made Sign out fail silently and
  // left the session valid on the server.
  const payload = body === undefined && method !== "GET" ? {} : body;
  const headers: Record<string, string> = {};
  if (payload !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") headers["x-csrf-token"] = csrfToken;

  const res = await fetch(`/api${path}`, {
    method,
    headers,
    credentials: "same-origin",
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  if (res.status === 204) return undefined as T;

  const isJson = res.headers.get("content-type")?.includes("application/json");
  const data = isJson ? await res.json() : await res.text();
  if (!res.ok) {
    const e = (data as any)?.error ?? {};
    throw new ApiError(res.status, e.code ?? "UNKNOWN", e.message ?? "Request failed", e.details);
  }
  return data as T;
}

/** Downloads an export via the browser without exposing anything in the URL beyond ids. */
export async function download(path: string) {
  const res = await fetch(`/api${path}`, { credentials: "same-origin" });
  if (!res.ok) throw new ApiError(res.status, "EXPORT_FAILED", "Export failed");
  const name = /filename="([^"]+)"/.exec(res.headers.get("content-disposition") ?? "")?.[1] ?? "export.txt";
  const url = URL.createObjectURL(await res.blob());
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  URL.revokeObjectURL(url);
  return res.headers.get("x-content-sha256");
}
