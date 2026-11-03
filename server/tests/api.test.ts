/**
 * API tests for T-final: malformed/oversized input, unauthorized request,
 * repeated submission, safe failure behaviour, and recovery after restart.
 */
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import request from "supertest";
import { beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { openDb, type DB } from "../src/repo/db.js";
import { createUser } from "../src/repo/users.js";

const sample = JSON.parse(readFileSync(new URL("../../fixtures/sample-policy.json", import.meta.url), "utf8"));

async function seed(db: DB) {
  await createUser(db, "admin", "admin-pass-123", "admin");
  await createUser(db, "operator", "operator-pass-123", "operator");
  await createUser(db, "viewer", "viewer-pass-123", "viewer");
}

async function login(app: ReturnType<typeof createApp>, username: string) {
  const res = await request(app).post("/api/auth/login").send({ username, password: `${username}-pass-123` });
  expect(res.status).toBe(200);
  return { cookie: res.headers["set-cookie"] as unknown as string[], csrf: res.body.csrfToken as string };
}

describe("API", () => {
  let db: DB;
  let app: ReturnType<typeof createApp>;
  let op: { cookie: string[]; csrf: string };
  let policyId: string;

  beforeAll(async () => {
    db = openDb(":memory:");
    await seed(db);
    app = createApp(db);
    op = await login(app, "operator");
    const res = await request(app)
      .post("/api/policies")
      .set("Cookie", op.cookie)
      .set("x-csrf-token", op.csrf)
      .send({ policy: sample });
    expect(res.status).toBe(201);
    policyId = res.body.policyId;
  });

  it("rejects wrong password with a generic message and logs it", async () => {
    const res = await request(app).post("/api/auth/login").send({ username: "operator", password: "nope" });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe("UNAUTHENTICATED");
    const row = db.prepare("SELECT * FROM audit_events WHERE action='auth.login' AND outcome='failure'").get();
    expect(row).toBeTruthy();
  });

  it("T-final: unauthenticated request is rejected", async () => {
    const res = await request(app).get("/api/policies");
    expect(res.status).toBe(401);
  });

  it("T-final: viewer gets a generic denial for operator actions and it is logged", async () => {
    const viewer = await login(app, "viewer");
    const res = await request(app)
      .post(`/api/policies/${policyId}/simulate`)
      .set("Cookie", viewer.cookie)
      .set("x-csrf-token", viewer.csrf)
      .send({ packet: { protocol: "tcp", src: "10.10.0.5", dst: "10.20.0.10", dstPort: 22 } });
    expect(res.status).toBe(403);
    expect(res.body.error).toEqual({ code: "FORBIDDEN", message: expect.any(String) });
    expect(JSON.stringify(res.body)).not.toContain("Admin SSH"); // no protected data leaked
    expect(db.prepare("SELECT * FROM audit_events WHERE action='authz.deny'").get()).toBeTruthy();
  });

  it("T-final: viewer cannot reach admin endpoints", async () => {
    const viewer = await login(app, "viewer");
    expect((await request(app).get("/api/admin/audit").set("Cookie", viewer.cookie)).status).toBe(403);
  });

  it("rejects state-changing requests without a CSRF token", async () => {
    const res = await request(app).post(`/api/policies/${policyId}/analyze`).set("Cookie", op.cookie).send({});
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe("CSRF_FAILED");
  });

  it("T-final: malformed policy is rejected with field-level details", async () => {
    const res = await request(app)
      .post("/api/policies")
      .set("Cookie", op.cookie)
      .set("x-csrf-token", op.csrf)
      .send({ policy: { ...sample, rules: [{ ...sample.rules[0], src: "10.0.0.1/8" }] } });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe("VALIDATION_FAILED");
    expect(JSON.stringify(res.body.error.details)).toContain("host bits");
  });

  it("T-final: invalid JSON returns a safe error, no stack trace", async () => {
    const res = await request(app)
      .post("/api/policies")
      .set("Cookie", op.cookie)
      .set("x-csrf-token", op.csrf)
      .set("Content-Type", "application/json")
      .send("{not json");
    expect(res.status).toBe(400);
    expect(JSON.stringify(res.body)).not.toMatch(/at .*\.(ts|js):\d+/);
  });

  it("T-final: oversized input is rejected", async () => {
    const res = await request(app)
      .post("/api/policies")
      .set("Cookie", op.cookie)
      .set("x-csrf-token", op.csrf)
      .send({ policy: { ...sample, name: "x" }, comment: "y".repeat(300 * 1024) });
    expect(res.status).toBe(413);
    expect(res.body.error.code).toBe("PAYLOAD_TOO_LARGE");
  });

  it("T-final: repeated submission does not create a duplicate version", async () => {
    const send = () =>
      request(app)
        .post(`/api/policies/${policyId}/versions`)
        .set("Cookie", op.cookie)
        .set("x-csrf-token", op.csrf)
        .send({ policy: sample });
    const res = await send();
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ unchanged: true, version: 1 });
  });

  it("full workflow: analyze → simulate → new version → diff → export", async () => {
    const auth = (r: request.Test) => r.set("Cookie", op.cookie).set("x-csrf-token", op.csrf);

    const analysis = await auth(request(app).post(`/api/policies/${policyId}/analyze`)).send({});
    expect(analysis.status).toBe(200);
    expect(analysis.body.summary.critical).toBe(0);

    const sim = await auth(request(app).post(`/api/policies/${policyId}/simulate`)).send({
      packet: { protocol: "tcp", src: "10.10.0.5", dst: "10.20.0.10", dstPort: 22 },
    });
    expect(sim.body).toMatchObject({ decision: "allow", matchedRuleId: "r1" });

    const v2 = await auth(request(app).post(`/api/policies/${policyId}/versions`)).send({
      policy: { ...sample, rules: sample.rules.slice(1) },
      comment: "remove SSH",
    });
    expect(v2.status).toBe(201);
    expect(v2.body.version).toBe(2);

    const diff = await request(app).get(`/api/policies/${policyId}/diff?from=1&to=2`).set("Cookie", op.cookie);
    expect(diff.body.diff.removed.map((r: { id: string }) => r.id)).toEqual(["r1"]);

    const exp = await request(app).get(`/api/policies/${policyId}/export?format=iptables`).set("Cookie", op.cookie);
    expect(exp.status).toBe(200);
    expect(exp.headers["x-content-sha256"]).toMatch(/^[0-9a-f]{64}$/);
  });

  it("audit log is append-only at the database level", () => {
    expect(() => db.prepare("DELETE FROM audit_events").run()).toThrow(/append-only/);
    expect(() => db.prepare("UPDATE audit_events SET outcome='success'").run()).toThrow(/append-only/);
  });

  it("audit log never stores passwords", () => {
    const all = JSON.stringify(db.prepare("SELECT * FROM audit_events").all());
    expect(all).not.toContain("-pass-123");
  });
});

describe("T-final: recovery after restart", () => {
  it("data and sessions survive closing and reopening the database", async () => {
    const file = path.join(mkdtempSync(path.join(tmpdir(), "ff-")), "test.db");
    let db = openDb(file);
    await seed(db);
    let app = createApp(db);
    const op = await login(app, "operator");
    const created = await request(app)
      .post("/api/policies")
      .set("Cookie", op.cookie)
      .set("x-csrf-token", op.csrf)
      .send({ policy: sample });
    db.close();

    db = openDb(file); // "restart"
    app = createApp(db);
    const res = await request(app).get(`/api/policies/${created.body.policyId}`).set("Cookie", op.cookie);
    expect(res.status).toBe(200);
    expect(res.body.policy.rules).toHaveLength(4);
    db.close();
  });
});
