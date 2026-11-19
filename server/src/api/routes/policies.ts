/**
 * Policy workflow: editor (FR-1) → analysis (FR-2, FR-3) → simulator (FR-4) → diff (FR-5) → export (FR-6).
 */
import { Router, type Request, type RequestHandler, type Response } from "express";
import { z } from "zod";
import {
  analyzePolicy,
  buildReport,
  DEFAULT_HINT_THRESHOLDS,
  diffPolicies,
  exportPolicy,
  normalizePolicy,
  parsePacket,
  renderReport,
  simulatePacket,
  type HintThresholds,
  type Packet,
  type SimulationResult,
} from "../../engine/index.js";
import { renderReport as renderHtmlReport, REPORT_MAX_SIMULATIONS } from "../../report/report.js";
import { recordAudit } from "../../repo/audit.js";
import type { DB } from "../../repo/db.js";
import {
  addVersion,
  createPolicy,
  getSetting,
  getVersion,
  listPolicies,
  listResults,
  listVersions,
  saveResult,
} from "../../repo/policies.js";
import { AppError } from "../errors.js";
import { currentUser, requireRole, sensitiveActionLimiter } from "../middleware.js";

const idParam = z.string().uuid();
const versionQuery = z.coerce.number().int().positive().optional();
// Version comments are shown in history and the HTML report; forbid control characters (log/report injection, ADV-5).
const submitSchema = z
  .object({ policy: z.unknown(), comment: z.string().max(200).regex(/^[^\x00-\x1f\x7f]*$/, "must not contain control characters").optional() })
  .strict();

/** Row shapes returned by the repository's listing queries (used by the report). */
type ResultRow = { kind: "analysis" | "simulation"; version: number; createdAt: string; input: unknown; output: unknown };
type VersionRow = { version: number; createdAt: string; comment: string | null; sha256: string };

export function policyRoutes(db: DB): Router {
  const r = Router();
  // Role check first, so a viewer's denied request doesn't spend the rate limit.
  const sensitive: RequestHandler[] = [requireRole(db, "operator"), sensitiveActionLimiter(db)];

  const audit = (req: Request, res: Response, action: string, target: string, details?: Record<string, unknown>) => {
    const u = currentUser(res);
    recordAudit(db, { actorId: u.id, actorName: u.username, action, outcome: "success", target, details, ip: req.ip });
  };

  const loadVersion = (req: Request) => {
    const id = idParam.parse(req.params.id);
    const version = versionQuery.parse(req.query.version);
    const v = getVersion(db, id, version);
    if (!v) throw new AppError("NOT_FOUND", "Policy or version not found");
    return v;
  };

  // ---- read (viewer+) ----
  r.get("/", (_req, res) => {
    res.json({ policies: listPolicies(db) });
  });

  r.get("/:id", (req, res) => {
    res.json(loadVersion(req));
  });

  r.get("/:id/versions", (req, res) => {
    res.json({ versions: listVersions(db, idParam.parse(req.params.id)) });
  });

  r.get("/:id/results", (req, res) => {
    res.json({ results: listResults(db, idParam.parse(req.params.id)) });
  });

  // ---- FR-1 rule editor (operator+) ----
  r.post("/", ...sensitive, (req, res) => {
    const body = submitSchema.parse(req.body);
    const policy = normalizePolicy(body.policy);
    const { version: v, unchanged } = createPolicy(db, policy, currentUser(res).id, body.comment);
    audit(req, res, unchanged ? "policy.duplicate" : "policy.create", v.policyId, { version: v.version, rules: policy.rules.length, sha256: v.sha256 });
    res.status(unchanged ? 200 : 201).json({ ...v, unchanged });
  });

  r.post("/:id/versions", ...sensitive, (req, res) => {
    const id = idParam.parse(req.params.id);
    const body = submitSchema.parse(req.body);
    const policy = normalizePolicy(body.policy);
    const result = addVersion(db, id, policy, currentUser(res).id, body.comment);
    if (!result) throw new AppError("NOT_FOUND", "Policy not found");
    audit(req, res, result.unchanged ? "policy.version.duplicate" : "policy.version.create", id, {
      version: result.version.version,
      sha256: result.version.sha256,
    });
    res.status(result.unchanged ? 200 : 201).json({ ...result.version, unchanged: result.unchanged });
  });

  // ---- FR-2 + FR-3 analysis ----
  r.post("/:id/analyze", ...sensitive, (req, res) => {
    const v = loadVersion(req);
    const thresholds = getSetting<HintThresholds>(db, "hintThresholds", DEFAULT_HINT_THRESHOLDS);
    const result = analyzePolicy(v.policy, thresholds);
    const resultId = saveResult(db, { policyId: v.policyId, version: v.version, kind: "analysis", output: result, engineVersion: result.engineVersion, userId: currentUser(res).id });
    audit(req, res, "policy.analyze", v.policyId, { version: v.version, resultId, summary: result.summary });
    res.json({ resultId, policyId: v.policyId, version: v.version, ...result });
  });

  // ---- FR-4 packet simulator ----
  r.post("/:id/simulate", ...sensitive, (req, res) => {
    const v = loadVersion(req);
    const packet = parsePacket(req.body?.packet);
    const result = simulatePacket(v.policy, packet);
    const resultId = saveResult(db, { policyId: v.policyId, version: v.version, kind: "simulation", input: packet, output: result, engineVersion: result.engineVersion, userId: currentUser(res).id });
    audit(req, res, "policy.simulate", v.policyId, { version: v.version, resultId, decision: result.decision, matchedRuleId: result.matchedRuleId });
    res.json({ resultId, policyId: v.policyId, version: v.version, packet, ...result });
  });

  // ---- FR-5 version comparison (viewer+) ----
  r.get("/:id/diff", (req, res) => {
    const id = idParam.parse(req.params.id);
    const q = z.object({ from: z.coerce.number().int().positive(), to: z.coerce.number().int().positive() }).parse(req.query);
    const a = getVersion(db, id, q.from);
    const b = getVersion(db, id, q.to);
    if (!a || !b) throw new AppError("NOT_FOUND", "Policy or version not found");
    res.json({ policyId: id, from: q.from, to: q.to, diff: diffPolicies(a.policy, b.policy) });
  });

  // ---- FR-6 export (operator+) ----
  r.get("/:id/export", ...sensitive, (req, res) => {
    const v = loadVersion(req);
    const format = z.enum(["json", "iptables"]).default("json").parse(req.query.format);
    const out = exportPolicy(v.policy, format, { version: v.version });
    audit(req, res, "policy.export", v.policyId, { version: v.version, format, sha256: out.sha256 });
    res
      .type(out.contentType)
      .setHeader("Content-Disposition", `attachment; filename="${out.filename}"`)
      .setHeader("X-Content-SHA256", out.sha256)
      .send(out.body);
  });

  // ---- FR-6 sanitized report (operator+) ----
  //   no `format`   → structured JSON for the in-app report card
  //   format=json   → the same JSON as a downloadable, SHA-256-stamped file
  //   format=html   → self-contained HTML (rules, findings, recent simulations,
  //                   version history; CSP blocks scripts) that prints to PDF
  // Fields are copied one by one so usernames and other personal data never reach a renderer.
  r.get("/:id/report", ...sensitive, (req, res) => {
    const v = loadVersion(req);
    const format = z.enum(["html", "json"]).optional().parse(req.query.format);
    const thresholds = getSetting<HintThresholds>(db, "hintThresholds", DEFAULT_HINT_THRESHOLDS);
    const analysis = analyzePolicy(v.policy, thresholds);
    const generatedAt = new Date().toISOString();

    let file: { filename: string; contentType: string; body: string; sha256: string };
    if (format === "html") {
      const simulations = (listResults(db, v.policyId, 500) as unknown as ResultRow[])
        .filter((x) => x.kind === "simulation" && x.version === v.version)
        .slice(0, REPORT_MAX_SIMULATIONS)
        .map((x) => ({ createdAt: x.createdAt, input: x.input as Packet, output: x.output as SimulationResult }));
      const versions = (listVersions(db, v.policyId) as VersionRow[]).map((x) => ({
        version: x.version,
        createdAt: x.createdAt,
        comment: x.comment,
        sha256: x.sha256,
      }));
      file = renderHtmlReport({
        policy: v.policy,
        version: v.version,
        versionSha256: v.sha256,
        versionCreatedAt: v.createdAt,
        versions,
        analysis,
        simulations,
        generatedAt,
      });
    } else {
      const report = buildReport(v.policy, analysis, { version: v.version, generatedAt, policyId: v.policyId });
      if (!format) {
        audit(req, res, "policy.report", v.policyId, { version: v.version, format: "view", summary: report.summary });
        res.json(report);
        return;
      }
      file = renderReport(report, format);
    }

    audit(req, res, "policy.report", v.policyId, { version: v.version, format, sha256: file.sha256, summary: analysis.summary });
    res
      .type(file.contentType)
      .setHeader("Content-Disposition", `attachment; filename="${file.filename}"`)
      .setHeader("X-Content-SHA256", file.sha256)
      .send(file.body);
  });

  return r;
}
