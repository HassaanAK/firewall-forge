import { Router } from "express";
import rateLimit from "express-rate-limit";
import { z } from "zod";
import { config, SESSION_COOKIE } from "../../config.js";
import { recordAudit } from "../../repo/audit.js";
import type { DB } from "../../repo/db.js";
import { DUMMY_HASH_PROMISE, verifyPassword } from "../../repo/password.js";
import { createSession, deleteSession, findUserByUsername } from "../../repo/users.js";
import { AppError } from "../errors.js";
import { asyncHandler, currentUser, requireAuth, type AuthedLocals } from "../middleware.js";

const loginSchema = z.object({ username: z.string().min(1).max(64), password: z.string().min(1).max(256) }).strict();

export function authRoutes(db: DB): Router {
  const r = Router();

  // Rate limit sensitive action: 10 login attempts per 15 minutes per IP.
  const loginLimiter = rateLimit({
    windowMs: 15 * 60_000,
    limit: 10,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    handler: (req, _res, next) => {
      recordAudit(db, { action: "auth.login", outcome: "denied", details: { reason: "rate_limited" }, ip: req.ip });
      next(new AppError("RATE_LIMITED", "Too many login attempts. Try again later."));
    },
  });

  r.post(
    "/login",
    loginLimiter,
    asyncHandler(async (req, res) => {
      const { username, password } = loginSchema.parse(req.body);
      const user = findUserByUsername(db, username);
      // Always run a hash comparison so response time doesn't reveal whether the user exists.
      const ok = await verifyPassword(password, user?.password_hash ?? (await DUMMY_HASH_PROMISE));
      if (!user || !ok) {
        recordAudit(db, { actorName: username, action: "auth.login", outcome: "failure", ip: req.ip });
        throw new AppError("UNAUTHENTICATED", "Invalid username or password");
      }
      const s = createSession(db, user.id, config.sessionTtlMinutes);
      res.cookie(SESSION_COOKIE, s.token, {
        httpOnly: true,
        sameSite: "strict",
        secure: config.isProduction,
        maxAge: config.sessionTtlMinutes * 60_000,
        path: "/",
      });
      recordAudit(db, { actorId: user.id, actorName: user.username, action: "auth.login", outcome: "success", ip: req.ip });
      res.json({ user: { id: user.id, username: user.username, role: user.role }, csrfToken: s.csrfToken, expiresAt: s.expiresAt });
    }),
  );

  r.post("/logout", requireAuth(db), (req, res) => {
    const user = currentUser(res);
    deleteSession(db, req.cookies[SESSION_COOKIE]);
    res.clearCookie(SESSION_COOKIE, { path: "/" });
    recordAudit(db, { actorId: user.id, actorName: user.username, action: "auth.logout", outcome: "success", ip: req.ip });
    res.status(204).end();
  });

  r.get("/me", requireAuth(db), (_req, res) => {
    const { user, csrfToken } = res.locals as AuthedLocals;
    res.json({ user, csrfToken });
  });

  return r;
}
