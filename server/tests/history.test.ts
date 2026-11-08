/**
 * Member A — evidence in history. The UI must be able to show full, reproducible
 * evidence for every stored result and compare two of them, so this pins the
 * contract that GET /policies/:id/results returns the complete engine output
 * (not just a summary) for both analyses and simulations.
 */
import request from "supertest";
import { beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { openDb, type DB } from "../src/repo/db.js";
import { createUser } from "../src/repo/users.js";

const policy = {
  name: "History evidence policy",
  defaultAction: "deny",
  rules: [
    { id: "r1", name: "SSH from anywhere", action: "allow", protocol: "tcp", src: "any", dst: "any", dstPorts: { from: 22, to: 22 }, enabled: true },
  ],
};

async function login(app: ReturnType<typeof createApp>, username: string) {
  const res = await request(app).post("/api/auth/login").send({ username, password: `${username}-pass-123` });
  return { cookie: res.headers["set-cookie"] as unknown as string[], csrf: res.body.csrfToken as string };
}

describe("GET /api/policies/:id/results (evidence in history)", () => {
  let db: DB;
  let app: ReturnType<typeof createApp>;
  let op: { cookie: string[]; csrf: string };
  let policyId: string;

  beforeAll(async () => {
    db = openDb(":memory:");
    await createUser(db, "operator", "operator-pass-123", "operator");
    app = createApp(db);
    op = await login(app, "operator");
    const auth = (r: request.Test) => r.set("Cookie", op.cookie).set("x-csrf-token", op.csrf);
    policyId = (await auth(request(app).post("/api/policies")).send({ policy })).body.policyId;
    await auth(request(app).post(`/api/policies/${policyId}/analyze`)).send({});
    await auth(request(app).post(`/api/policies/${policyId}/simulate`)).send({ packet: { protocol: "tcp", src: "10.0.0.5", dst: "10.20.0.10", dstPort: 22 } });
  });

  it("keeps the full analysis evidence — findings, summary, thresholds, engine", async () => {
    const res = await request(app).get(`/api/policies/${policyId}/results`).set("Cookie", op.cookie);
    expect(res.status).toBe(200);
    const analysis = res.body.results.find((r: { kind: string }) => r.kind === "analysis");
    expect(analysis.engineVersion).toMatch(/\d+\.\d+\.\d+/);
    expect(Array.isArray(analysis.output.findings)).toBe(true);
    expect(analysis.output.findings.length).toBeGreaterThan(0);
    expect(analysis.output.summary).toBeTruthy();
    expect(analysis.output.thresholds).toMatchObject({ broadPrefix: expect.any(Number), widePortCount: expect.any(Number) });
    // Each finding carries the evidence a reviewer needs to reproduce it.
    expect(analysis.output.findings[0]).toMatchObject({ code: expect.any(String), severity: expect.any(String), message: expect.any(String) });
  });

  it("keeps the full simulation evidence — input packet, decision and per-rule trace", async () => {
    const res = await request(app).get(`/api/policies/${policyId}/results`).set("Cookie", op.cookie);
    const sim = res.body.results.find((r: { kind: string }) => r.kind === "simulation");
    expect(sim.input).toMatchObject({ protocol: "tcp", src: "10.0.0.5", dst: "10.20.0.10", dstPort: 22 });
    expect(sim.output.decision).toBe("allow");
    expect(Array.isArray(sim.output.trace)).toBe(true);
    expect(sim.output.trace[0]).toMatchObject({ ruleId: expect.any(String), reason: expect.any(String) });
  });
});
