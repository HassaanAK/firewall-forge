/**
 * Stable error codes. Clients get { error: { code, message, details? } } — never a stack trace.
 */
import type { ErrorRequestHandler, Request, Response } from "express";
import { ZodError } from "zod";
import { SESSION_COOKIE } from "../config.js";
import { IpParseError } from "../engine/ip.js";
import { recordAudit } from "../repo/audit.js";
import type { DB } from "../repo/db.js";
import { getSession, type User } from "../repo/users.js";

export const ErrorCodes = {
  VALIDATION_FAILED: 400,
  UNAUTHENTICATED: 401,
  FORBIDDEN: 403,
  CSRF_FAILED: 403,
  NOT_FOUND: 404,
  PAYLOAD_TOO_LARGE: 413,
  UNSUPPORTED_MEDIA_TYPE: 415,
  RATE_LIMITED: 429,
  INTERNAL: 500,
} as const;
export type ErrorCode = keyof typeof ErrorCodes;

export class AppError extends Error {
  constructor(
    public code: ErrorCode,
    message: string,
    public details?: unknown,
  ) {
    super(message);
  }
}

/** These are audited where they are raised, with more context than is available here. */
const AUDITED_AT_SOURCE = new Set<ErrorCode>(["FORBIDDEN", "CSRF_FAILED", "RATE_LIMITED"]);

function alreadyAudited(code: ErrorCode, req: Request): boolean {
  if (AUDITED_AT_SOURCE.has(code)) return true;
  // Login records its own failures, and a 401 from /auth/me is a normal signed-out page load.
  return code === "UNAUTHENTICATED" && req.path.startsWith("/api/auth/");
}

/**
 * Records that a request failed. Stores the field paths that were rejected but
 * never the submitted values, which may contain secrets or personal data.
 */
function auditFailure(db: DB, req: Request, res: Response, e: AppError, ref?: string): void {
  try {
    // Body-parsing errors happen before requireAuth runs, so look the session up here.
    const token = req.cookies?.[SESSION_COOKIE];
    const user: User | undefined = res.locals.user ?? (typeof token === "string" ? getSession(db, token)?.user : undefined);
    const fields = Array.isArray(e.details) ? e.details.map((d: { path: string }) => d.path) : undefined;
    recordAudit(db, {
      actorId: user?.id,
      actorName: user?.username,
      action: e.code === "INTERNAL" ? "request.error" : "request.rejected",
      outcome: "failure",
      target: `${req.method} ${req.path}`.slice(0, 200),
      details: { code: e.code, ref, fields },
      ip: req.ip,
    });
  } catch (auditError) {
    // Losing an audit row must not turn a safe error response into a crash.
    console.error("Could not write audit event", auditError);
  }
}

export function createErrorHandler(db: DB): ErrorRequestHandler {
  return (err, req, res, _next) => {
    let e: AppError;
    let ref: string | undefined;
    if (err instanceof AppError) e = err;
    else if (err instanceof ZodError)
      e = new AppError(
        "VALIDATION_FAILED",
        "Input failed validation",
        err.issues.slice(0, 20).map((i) => ({ path: i.path.join("."), message: i.message })),
      );
    else if (err instanceof IpParseError) e = new AppError("VALIDATION_FAILED", err.message);
    else if (err?.type === "entity.too.large") e = new AppError("PAYLOAD_TOO_LARGE", "Request body is too large");
    else if (err?.type === "entity.parse.failed") e = new AppError("VALIDATION_FAILED", "Body is not valid JSON");
    else {
      // Log internally with a correlation id; expose only the id.
      ref = Math.random().toString(36).slice(2, 10);
      console.error(`[${ref}] ${req.method} ${req.path}`, err);
      e = new AppError("INTERNAL", `Unexpected error (ref ${ref})`);
    }
    if (!alreadyAudited(e.code, req)) auditFailure(db, req, res, e, ref);
    res.status(ErrorCodes[e.code]).json({ error: { code: e.code, message: e.message, details: e.details } });
  };
}
