/**
 * Authentication, authorization and CSRF — all enforced on the server.
 */
import type { NextFunction, Request, RequestHandler, Response } from "express";
import rateLimit from "express-rate-limit";
import { timingSafeEqual } from "node:crypto";
import { config, SESSION_COOKIE } from "../config.js";
import { recordAudit } from "../repo/audit.js";
import type { DB } from "../repo/db.js";
import { getSession, type Role, type User } from "../repo/users.js";
import { AppError } from "./errors.js";

/** Role hierarchy: admin ⊃ operator ⊃ viewer. */
const RANK: Record<Role, number> = { viewer: 1, operator: 2, admin: 3 };

export interface AuthedLocals {
  user: User;
  csrfToken: string;
}

export function currentUser(res: Response): User {
  return (res.locals as AuthedLocals).user;
}

export function requireAuth(db: DB): RequestHandler {
  return (req, res, next) => {
    const token = req.cookies?.[SESSION_COOKIE];
    const session = typeof token === "string" ? getSession(db, token) : null;
    if (!session) return next(new AppError("UNAUTHENTICATED", "Sign in required"));
    Object.assign(res.locals, session);

    // CSRF: state-changing requests must echo the per-session token in a header.
    if (!["GET", "HEAD", "OPTIONS"].includes(req.method)) {
      const sent = Buffer.from(String(req.get("x-csrf-token") ?? ""));
      const expected = Buffer.from(session.csrfToken);
      if (sent.length !== expected.length || !timingSafeEqual(sent, expected)) {
        recordAudit(db, { actorId: session.user.id, actorName: session.user.username, action: "csrf.reject", outcome: "denied", target: req.path, ip: req.ip });
        return next(new AppError("CSRF_FAILED", "Missing or invalid CSRF token"));
      }
    }
    next();
  };
}

/** Generic denial for insufficient role; the attempt is logged without the protected record. */
export function requireRole(db: DB, minimum: Role): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    const user = currentUser(res);
    if (RANK[user.role] >= RANK[minimum]) return next();
    recordAudit(db, {
      actorId: user.id,
      actorName: user.username,
      action: "authz.deny",
      outcome: "denied",
      target: `${req.method} ${req.baseUrl}${req.route?.path ?? req.path}`,
      details: { role: user.role, required: minimum },
      ip: req.ip,
    });
    next(new AppError("FORBIDDEN", "You do not have permission to perform this action"));
  };
}

/**
 * Per-user limit on actions that write results or configuration, or release a policy.
 * Mount after requireAuth, because the limit is counted per signed-in user.
 */
export function sensitiveActionLimiter(db: DB): RequestHandler {
  return rateLimit({
    windowMs: 60_000,
    limit: config.sensitiveActionsPerMinute,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    keyGenerator: (_req, res) => currentUser(res).id,
    handler: (req, res, next) => {
      const { used, limit } = (req as Request & { rateLimit: { used: number; limit: number } }).rateLimit;
      // Log only the first denial in each window, so a flood can't also flood the audit log.
      if (used === limit + 1) {
        const user = currentUser(res);
        recordAudit(db, { actorId: user.id, actorName: user.username, action: "rate_limit", outcome: "denied", target: `${req.method} ${req.baseUrl}${req.path}`, ip: req.ip });
      }
      next(new AppError("RATE_LIMITED", "Too many requests. Try again in a minute."));
    },
  });
}

/** Wraps async handlers so rejections reach the error handler (Express 4). */
export const asyncHandler =
  (fn: (req: Request, res: Response, next: NextFunction) => Promise<unknown>): RequestHandler =>
  (req, res, next) => {
    fn(req, res, next).catch(next);
  };
