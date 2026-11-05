import cookieParser from "cookie-parser";
import express from "express";
import helmet from "helmet";
import fs from "node:fs";
import path from "node:path";
import { config, ROOT_DIR } from "./config.js";
import { AppError, createErrorHandler } from "./api/errors.js";
import { requireAuth, requireRole } from "./api/middleware.js";
import { adminRoutes } from "./api/routes/admin.js";
import { authRoutes } from "./api/routes/auth.js";
import { policyRoutes } from "./api/routes/policies.js";
import type { DB } from "./repo/db.js";

/** Builds the Express app. Kept separate from index.ts so tests can use an in-memory DB. */
export function createApp(db: DB) {
  const app = express();
  app.disable("x-powered-by");
  app.use(helmet());
  app.use(cookieParser());

  // Only JSON bodies, with a hard size cap (oversized input → 413 PAYLOAD_TOO_LARGE).
  app.use("/api", (req, _res, next) => {
    // req.is() is null when there is no body (e.g. logout), false when the type is wrong.
    if (["POST", "PUT", "PATCH"].includes(req.method) && req.is("application/json") === false) {
      return next(new AppError("UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json"));
    }
    next();
  });
  app.use(express.json({ limit: `${config.maxBodyKb}kb`, strict: true }));

  app.get("/api/health", (_req, res) => {
    res.json({ status: "ok" });
  });
  app.use("/api/auth", authRoutes(db));
  app.use("/api/policies", requireAuth(db), policyRoutes(db));
  app.use("/api/admin", requireAuth(db), requireRole(db, "admin"), adminRoutes(db));

  app.use("/api", (_req, _res, next) => next(new AppError("NOT_FOUND", "Unknown endpoint")));

  // After `npm run build`, serve the built React app from the same origin (single-port demo).
  const clientDist = path.join(ROOT_DIR, "client", "dist");
  if (fs.existsSync(clientDist)) {
    app.use(express.static(clientDist));
    app.get("*", (_req, res) => res.sendFile(path.join(clientDist, "index.html")));
  }

  app.use(createErrorHandler(db));
  return app;
}
