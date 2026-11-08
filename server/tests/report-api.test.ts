/**
 * Member A — report endpoint (GET /api/policies/:id/report).
 * Covers: structured view for the UI, sanitized HTML download with an integrity
 * hash, role enforcement (operator+), 404s, and that every generation is audited.
 */
import { createHash } from "node:crypto";
import request from "supertest";
import { beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { openDb, type DB } from "../src/repo/db.js";
import { createUser } from "../src/repo/users.js";

const hostilePolicy = {
  name: "Report API policy",
  defaultAction: "deny",
  rules: [
    { id: "r1", name: "SSH <script>alert(1)</script>", action: "allow", protocol: "tcp", src: "any", dst: "any", dstPorts: { from: 22, to: 22 }, enabled: true },
  ],
};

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

describe("GET /api/policies/:id/report", () => {
  let db: DB;
  let app: ReturnType<typeof createApp>;
  let op: { cookie: string[]; csrf: string };
  let policyId: string;

  beforeAll(async () => {
    db = openDb(":memory:");
    await seed(db);
    app = createApp(db);
    op = await login(app, "operator");
    const created = await request(app).post("/api/policies").set("Cookie", op.cookie).set("x-csrf-token", op.csrf).send({ policy: hostilePolicy });
    expect(created.status).toBe(201);
    policyId = created.body.policyId;
  });

  it("returns a structured report for the UI and audits it", async () => {
    const res = await request(app).get(`/api/policies/${policyId}/report`).set("Cookie", op.cookie);
    expect(res.status).toBe(200);
    expect(res.body.schema).toBe("firewall-forge-report/v1");
    expect(res.body.policy).toMatchObject({ policyId, name: "Report API policy", version: 1, defaultAction: "deny", ruleCount: 1 });
    expect(Array.isArray(res.body.findings)).toBe(true);
    expect(res.body.totalFindings).toBe(res.body.findings.length);
    expect(db.prepare("SELECT * FROM audit_events WHERE action='policy.report'").get()).toBeTruthy();
  });

  it("downloads a sanitized, self-contained HTML report with an integrity hash", async () => {
    const res = await request(app).get(`/api/policies/${policyId}/report?format=html`).set("Cookie", op.cookie);
    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toContain("text/html");
    expect(res.headers["content-disposition"]).toMatch(/attachment; filename=".*\.html"/);
    expect(res.headers["x-content-sha256"]).toMatch(/^[0-9a-f]{64}$/);
    // Integrity header matches the exact bytes sent.
    expect(res.headers["x-content-sha256"]).toBe(createHash("sha256").update(res.text).digest("hex"));
    // Hostile rule name is escaped, never emitted as live markup.
    expect(res.text).toContain("&lt;script&gt;");
    expect(res.text).not.toContain("<script>alert(1)</script>");
  });

  it("audits the download with its format and content hash", async () => {
    await request(app).get(`/api/policies/${policyId}/report?format=html`).set("Cookie", op.cookie);
    const row = db.prepare("SELECT * FROM audit_events WHERE action='policy.report' AND details LIKE '%html%' ORDER BY id DESC LIMIT 1").get() as { details: string };
    const details = JSON.parse(row.details);
    expect(details).toMatchObject({ format: "html", version: 1 });
    expect(details.sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("requires authentication", async () => {
    const res = await request(app).get(`/api/policies/${policyId}/report`);
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe("UNAUTHENTICATED");
  });

  it("denies a viewer, logs the attempt, and leaks no policy contents (operator+ only)", async () => {
    const viewer = await login(app, "viewer");
    const res = await request(app).get(`/api/policies/${policyId}/report`).set("Cookie", viewer.cookie);
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe("FORBIDDEN");
    // A denial must not reveal the protected policy or its rule names.
    const bodyText = JSON.stringify(res.body);
    expect(bodyText).not.toContain("Report API policy");
    expect(bodyText).not.toContain("<script>");
    expect(db.prepare("SELECT * FROM audit_events WHERE action='authz.deny'").get()).toBeTruthy();
  });

  it("returns 404 for a well-formed but unknown policy id", async () => {
    const res = await request(app).get(`/api/policies/00000000-0000-4000-8000-000000000000/report`).set("Cookie", op.cookie);
    expect(res.status).toBe(404);
  });

  it("rejects an unsupported format", async () => {
    const res = await request(app).get(`/api/policies/${policyId}/report?format=pdf`).set("Cookie", op.cookie);
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe("VALIDATION_FAILED");
  });
});
