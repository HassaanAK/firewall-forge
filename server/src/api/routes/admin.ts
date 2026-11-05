import { Router } from "express";
import { z } from "zod";
import { DEFAULT_HINT_THRESHOLDS, type HintThresholds } from "../../engine/index.js";
import { listAudit, recordAudit } from "../../repo/audit.js";
import type { DB } from "../../repo/db.js";
import { getSetting, setSetting } from "../../repo/policies.js";
import { listUsers } from "../../repo/users.js";
import { currentUser, sensitiveActionLimiter } from "../middleware.js";

const thresholdSchema = z
  .object({
    broadPrefix: z.number().int().min(0).max(32),
    widePortCount: z.number().int().min(1).max(65535),
  })
  .strict();

/** Mounted behind requireRole("admin"). */
export function adminRoutes(db: DB): Router {
  const r = Router();

  r.get("/audit", (req, res) => {
    const q = z
      .object({
        action: z.string().max(64).optional(),
        outcome: z.enum(["success", "failure", "denied"]).optional(),
        limit: z.coerce.number().int().min(1).max(500).default(100),
      })
      .parse(req.query);
    res.json({ events: listAudit(db, q) });
  });

  r.get("/users", (_req, res) => {
    res.json({ users: listUsers(db) });
  });

  r.get("/settings", (_req, res) => {
    res.json({ hintThresholds: getSetting<HintThresholds>(db, "hintThresholds", DEFAULT_HINT_THRESHOLDS) });
  });

  // High-impact: changes how every future analysis is scored. Client must confirm first.
  r.put("/settings/hint-thresholds", sensitiveActionLimiter(db), (req, res) => {
    const before = getSetting<HintThresholds>(db, "hintThresholds", DEFAULT_HINT_THRESHOLDS);
    const after = thresholdSchema.parse(req.body);
    setSetting(db, "hintThresholds", after);
    const u = currentUser(res);
    recordAudit(db, { actorId: u.id, actorName: u.username, action: "config.change", outcome: "success", target: "hintThresholds", details: { before, after }, ip: req.ip });
    res.json({ hintThresholds: after });
  });

  return r;
}
