/**
 * Day-3 D: the proposal's worked example, start to finish, through the real API.
 *
 * Each step W1–W11 follows docs/user-guide.md section 4 ("Example walkthrough")
 * so the demo script and this test cannot drift apart. If this file passes,
 * the worked example "runs without help" (the Day-3 feature-freeze gate).
 */
import { readFileSync } from "node:fs";
import request from "supertest";
import { beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { openDb, type DB } from "../src/repo/db.js";
import { createUser } from "../src/repo/users.js";

const fixture = (f: string) => JSON.parse(readFileSync(new URL(`../../fixtures/${f}`, import.meta.url), "utf8"));
const sample = fixture("sample-policy.json");
const flawed = fixture("flawed-policy.json");

type Session = { cookie: string[]; csrf: string };
type App = ReturnType<typeof createApp>;

async function login(app: App, username: string): Promise<Session> {
  const res = await request(app).post("/api/auth/login").send({ username, password: `${username}-pass-123` });
  expect(res.status).toBe(200);
  return { cookie: res.headers["set-cookie"] as unknown as string[], csrf: res.body.csrfToken };
}

const GUEST_HTTPS = { protocol: "tcp", src: "192.168.50.7", dst: "10.20.0.5", dstPort: 443 };

describe.sequential("Worked example (user guide §4)", () => {
  let db: DB;
  let app: App;
  let op: Session;
  let admin: Session;
  let viewer: Session;
  let sampleId: string;
  let flawedId: string;
  const post = (s: Session, url: string) => request(app).post(url).set("Cookie", s.cookie).set("x-csrf-token", s.csrf);
  const get = (s: Session, url: string) => request(app).get(url).set("Cookie", s.cookie);

  beforeAll(async () => {
    db = openDb(":memory:");
    await createUser(db, "admin", "admin-pass-123", "admin");
    await createUser(db, "operator", "operator-pass-123", "operator");
    await createUser(db, "viewer", "viewer-pass-123", "viewer");
    app = createApp(db);
    op = await login(app, "operator");
    admin = await login(app, "admin");
    viewer = await login(app, "viewer");
    // Same two policies that `npm run seed` loads.
    sampleId = (await post(op, "/api/policies").send({ policy: sample, comment: "Seeded" })).body.policyId;
    flawedId = (await post(op, "/api/policies").send({ policy: flawed, comment: "Seeded" })).body.policyId;
  });

  it("W1 analyze v1: 2 medium, 0 critical — BROAD_NETWORK on r2, CONFLICT on r4", async () => {
    const res = await post(op, `/api/policies/${sampleId}/analyze?version=1`).send({});
    expect(res.status).toBe(200);
    expect(res.body.summary).toMatchObject({ critical: 0, medium: 2 });
    const keys = res.body.findings.map((f: { code: string; ruleId: string }) => `${f.code}:${f.ruleId}`).sort();
    expect(keys).toEqual(["BROAD_NETWORK:r2", "CONFLICT:r4"]);
  });

  it("W2 simulate guest HTTPS on v1 → ALLOW by r2", async () => {
    const res = await post(op, `/api/policies/${sampleId}/simulate?version=1`).send({ packet: GUEST_HTTPS });
    expect(res.body).toMatchObject({ decision: "allow", matchedRuleId: "r2" });
  });

  it("W3 move r4 above r2 and save as v2", async () => {
    const [r1, r2, r3, r4] = sample.rules;
    const res = await post(op, `/api/policies/${sampleId}/versions`).send({
      policy: { ...sample, rules: [r1, r4, r2, r3] },
      comment: "guest block first",
    });
    expect(res.status).toBe(201);
    expect(res.body.version).toBe(2);
  });

  it("W4 same packet on v2 → DENY by r4; CONFLICT now reported on r2", async () => {
    const sim = await post(op, `/api/policies/${sampleId}/simulate?version=2`).send({ packet: GUEST_HTTPS });
    expect(sim.body).toMatchObject({ decision: "deny", matchedRuleId: "r4" });
    const an = await post(op, `/api/policies/${sampleId}/analyze?version=2`).send({});
    expect(an.body.summary.medium).toBe(2);
    const conflict = an.body.findings.find((f: { code: string }) => f.code === "CONFLICT");
    expect(conflict).toMatchObject({ ruleId: "r2", relatedRuleId: "r4" });
  });

  it("W5 diff v1 → v2: r4 moved 4th → 2nd, r2 and r3 down one, nothing modified", async () => {
    const res = await get(op, `/api/policies/${sampleId}/diff?from=1&to=2`);
    const { diff } = res.body;
    expect(diff.added).toEqual([]);
    expect(diff.removed).toEqual([]);
    expect(diff.modified).toEqual([]);
    const moved = Object.fromEntries(diff.moved.map((m: { ruleId: string; fromIndex: number; toIndex: number }) => [m.ruleId, [m.fromIndex, m.toIndex]]));
    expect(moved.r4).toEqual([3, 1]);
  });

  it("W6 history holds both simulations: ALLOW by r2 (v1) → DENY by r4 (v2)", async () => {
    const res = await get(op, `/api/policies/${sampleId}/results`);
    const sims = res.body.results.filter((r: { kind: string }) => r.kind === "simulation");
    const byVersion = Object.fromEntries(sims.map((s: { version: number; output: { decision: string; matchedRuleId: string } }) => [s.version, `${s.output.decision}:${s.output.matchedRuleId}`]));
    expect(byVersion).toEqual({ 1: "allow:r2", 2: "deny:r4" });
  });

  it("W7 flawed policy: 1 critical, 3 high, 4 medium, 1 low; SHADOWED on f2", async () => {
    const res = await post(op, `/api/policies/${flawedId}/analyze`).send({});
    expect(res.body.summary).toMatchObject({ critical: 1, high: 3, medium: 4, low: 1 });
    expect(res.body.findings.some((f: { code: string; ruleId: string }) => f.code === "SHADOWED" && f.ruleId === "f2")).toBe(true);
  });

  it("W8 HTML report downloads, is sanitized and SHA-256 stamped", async () => {
    const res = await get(op, `/api/policies/${flawedId}/report?format=html`).set("x-csrf-token", op.csrf);
    expect(res.status).toBe(200);
    expect(res.headers["content-disposition"]).toMatch(/^attachment;/);
    expect(res.headers["x-content-sha256"]).toMatch(/^[0-9a-f]{64}$/);
    expect(res.text).toMatch(/Content-Security-Policy[^>]*default-src 'none'/i); // CSP inside the file itself
    expect(res.text).not.toContain("operator"); // no usernames in a shared report
  });

  it("W9 admin changes a threshold; config.change and policy.report are audited", async () => {
    const put = await request(app)
      .put("/api/admin/settings/hint-thresholds")
      .set("Cookie", admin.cookie)
      .set("x-csrf-token", admin.csrf)
      .send({ broadPrefix: 8, widePortCount: 100 });
    expect(put.status).toBe(200);
    const audit = (await get(admin, "/api/admin/audit?limit=500")).body.events as { action: string; details: unknown }[];
    const text = (d: unknown) => (typeof d === "string" ? d : JSON.stringify(d));
    const change = audit.find((e) => e.action === "config.change");
    expect(text(change?.details)).toMatch(/"before".*"broadPrefix":16.*"after".*"broadPrefix":8/);
    const report = audit.find((e) => e.action === "policy.report");
    expect(text(report?.details)).toMatch(/[0-9a-f]{64}/);
  });

  it("W10 re-analysis uses the new threshold, so the two analyses differ", async () => {
    await post(op, `/api/policies/${sampleId}/analyze?version=2`).send({});
    const res = await get(op, `/api/policies/${sampleId}/results`);
    const v2 = res.body.results.filter((r: { kind: string; version: number }) => r.kind === "analysis" && r.version === 2);
    expect(v2).toHaveLength(2);
    const thresholds = v2.map((r: { output: { thresholds: { broadPrefix: number } } }) => r.output.thresholds.broadPrefix).sort();
    expect(thresholds).toEqual([16, 8]);
  });

  it("W11 viewer can read but gets a generic 403 for actions, recorded as authz.deny", async () => {
    expect((await get(viewer, `/api/policies/${sampleId}`)).status).toBe(200);
    expect((await get(viewer, `/api/policies/${sampleId}/results`)).status).toBe(200);
    const denied = await post(viewer, `/api/policies/${sampleId}/analyze`).send({});
    expect(denied.status).toBe(403);
    expect(denied.body.error.code).toBe("FORBIDDEN");
    const audit = (await get(admin, "/api/admin/audit?action=authz.deny")).body.events;
    expect(audit.length).toBeGreaterThan(0);
  });
});
