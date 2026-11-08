/**
 * FR-6 sanitized report: the HTML cannot run injected script, carries the
 * evidence needed to reproduce the result, and leaves out personal data.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import request from "supertest";
import { beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { analyzePolicy, normalizePolicy, simulatePacket, type Policy } from "../src/engine/index.js";
import { openDb, type DB } from "../src/repo/db.js";
import { createUser } from "../src/repo/users.js";
import { escapeHtml, renderReport, type ReportInput } from "../src/report/report.js";

const fixture = (name: string) => JSON.parse(readFileSync(new URL(`../../fixtures/${name}`, import.meta.url), "utf8"));
const sample: Policy = normalizePolicy(fixture("sample-policy.json"));
const flawed: Policy = normalizePolicy(fixture("flawed-policy.json"));

/** Every tag a hostile policy might try to smuggle into the report. */
const ACTIVE_CONTENT = /<\s*(script|img|iframe|object|embed|link|svg|form|base|meta\s+http-equiv="refresh")/i;

function input(policy: Policy, extra: Partial<ReportInput> = {}): ReportInput {
  const packet = { protocol: "tcp" as const, src: "10.10.0.5", dst: "10.20.0.10", dstPort: 22 };
  return {
    policy,
    version: 3,
    versionSha256: "a".repeat(64),
    versionCreatedAt: "2026-11-08 10:00:00",
    versions: [{ version: 3, createdAt: "2026-11-08 10:00:00", comment: "tighten SSH", sha256: "a".repeat(64) }],
    analysis: analyzePolicy(policy),
    simulations: [{ createdAt: "2026-11-08 10:01:00", input: packet, output: simulatePacket(policy, packet) }],
    generatedAt: "2026-11-08T10:02:00.000Z",
    ...extra,
  };
}

describe("FR-6 report: rendering", () => {
  it("FR-6.R1 escapes policy text, so a hostile rule name or comment is shown, not run", () => {
    const hostile = normalizePolicy({
      name: `Lab <script>alert("name")</script>`,
      defaultAction: "deny",
      rules: [
        {
          id: "x1",
          name: `<img src=x onerror="alert('rule')">`,
          action: "allow",
          protocol: "tcp",
          src: "10.0.0.0/24",
          dst: "10.0.1.5",
          dstPorts: { from: 22, to: 22 },
          enabled: true,
          comment: `"><iframe src="https://evil.example"></iframe>`,
        },
      ],
    });
    const html = renderReport(input(hostile, { versions: [{ version: 3, createdAt: "x", comment: `</td><script>alert(3)</script>`, sha256: "b" }] })).body;
    // Strip the one legitimate <meta http-equiv> (the CSP) before scanning for active content.
    expect(html.replace(/<meta http-equiv="Content-Security-Policy"[^>]*>/, "")).not.toMatch(ACTIVE_CONTENT);
    expect(html).toContain("&lt;img src=x onerror=&quot;alert(&#39;rule&#39;)&quot;&gt;");
    expect(html).toContain("Lab &lt;script&gt;alert(&quot;name&quot;)&lt;/script&gt;");
    expect(html).toContain("&lt;/td&gt;&lt;script&gt;");
  });

  it("FR-6.R2 declares a CSP that blocks scripts and network loads, and has no links out", () => {
    const html = renderReport(input(sample)).body;
    expect(html).toMatch(/<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'/);
    expect(html).not.toMatch(/\b(src|href)\s*=/i);
    expect(html).not.toMatch(/https?:\/\//i);
  });

  it("FR-6.R3 carries the evidence to reproduce the result", () => {
    const i = input(flawed);
    const html = renderReport(i).body;
    for (const f of i.analysis.findings) {
      expect(html).toContain(escapeHtml(f.code));
      expect(html).toContain(escapeHtml(f.message));
      expect(html).toContain(escapeHtml(f.recommendation));
    }
    expect(html).toContain("Action needed");
    expect(html).toContain(`engine ${i.analysis.engineVersion}`);
    expect(html).toContain("prefix shorter than /16");
    expect(html).toContain("more than 100 ports");
    expect(html).toContain("a".repeat(64)); // version SHA-256
    for (const r of flawed.rules) expect(html).toContain(`<code>${r.id}</code>`);
  });

  it("FR-6.R4 a clean policy shows a completed, non-alarming status", () => {
    const clean = normalizePolicy({
      name: "Clean",
      defaultAction: "deny",
      rules: [{ id: "c1", name: "Web", action: "allow", protocol: "tcp", src: "10.1.0.0/24", dst: "10.2.0.10", dstPorts: { from: 443, to: 443 }, enabled: true }],
    });
    const html = renderReport(input(clean)).body;
    expect(html).toContain("No issues found");
    expect(html).not.toContain("Action needed");
    expect(html).toContain("No findings");
  });

  it("FR-6.R5 lists simulations with their decision and caps the list", () => {
    const one = input(sample).simulations[0];
    const many = Array.from({ length: 30 }, () => one);
    const html = renderReport(input(sample, { simulations: many })).body;
    expect(html).toContain("tcp 10.10.0.5 → 10.20.0.10:22");
    expect(html.match(/tcp 10\.10\.0\.5 → 10\.20\.0\.10:22/g)).toHaveLength(20);
  });

  it("FR-6.R6 names the file safely and hashes exactly the body", () => {
    const out = renderReport(input({ ...sample, name: `../../etc/passwd "x"` }));
    expect(out.filename).toBe("_etc_passwd_x__v3_report.html");
    expect(out.sha256).toBe(createHash("sha256").update(out.body).digest("hex"));
    expect(out.contentType).toBe("text/html; charset=utf-8");
  });
});

describe("FR-6 report: API", () => {
  let db: DB;
  let app: ReturnType<typeof createApp>;
  let policyId: string;
  // Distinctive names, so the test can prove they never appear in the report.
  const OPERATOR = "op-reporttest-7f3a";
  const VIEWER = "vw-reporttest-9c1e";
  let op: { cookie: string[]; csrf: string };

  const login = async (username: string) => {
    const res = await request(app).post("/api/auth/login").send({ username, password: `${username}-pw-123456` });
    expect(res.status).toBe(200);
    return { cookie: res.headers["set-cookie"] as unknown as string[], csrf: res.body.csrfToken as string };
  };

  beforeAll(async () => {
    db = openDb(":memory:");
    await createUser(db, OPERATOR, `${OPERATOR}-pw-123456`, "operator");
    await createUser(db, VIEWER, `${VIEWER}-pw-123456`, "viewer");
    app = createApp(db);
    op = await login(OPERATOR);
    const created = await request(app).post("/api/policies").set("Cookie", op.cookie).set("x-csrf-token", op.csrf).send({ policy: fixture("flawed-policy.json"), comment: "seed" });
    policyId = created.body.policyId;
    await request(app)
      .post(`/api/policies/${policyId}/simulate`)
      .set("Cookie", op.cookie)
      .set("x-csrf-token", op.csrf)
      .send({ packet: { protocol: "tcp", src: "10.1.2.3", dst: "10.9.9.9", dstPort: 443 } });
  });

  it("FR-6.R7 an operator downloads an HTML attachment whose SHA-256 matches the header and the audit log", async () => {
    const res = await request(app).get(`/api/policies/${policyId}/report?format=html&version=1`).set("Cookie", op.cookie).buffer(true);
    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toMatch(/^text\/html; charset=utf-8/);
    expect(res.headers["content-disposition"]).toMatch(/^attachment; filename="Flawed_policy_seeded_mistakes__v1_report\.html"$/);
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    const body = res.text;
    const hash = createHash("sha256").update(body).digest("hex");
    expect(res.headers["x-content-sha256"]).toBe(hash);

    const row = db.prepare("SELECT * FROM audit_events WHERE action = 'policy.report' ORDER BY id DESC").get() as { actor_name: string; outcome: string; details: string };
    expect(row.outcome).toBe("success");
    expect(row.actor_name).toBe(OPERATOR); // who exported is in the audit log...
    expect(JSON.parse(row.details)).toMatchObject({ version: 1, format: "html", sha256: hash });

    expect(body).toContain("tcp 10.1.2.3 → 10.9.9.9:443"); // the stored simulation is included
    expect(body).toContain("SHADOWED");
  });

  it.each(["?format=html", "?format=json", ""])("FR-6.R8 the report (%s) leaves out usernames and user IP addresses", async (query) => {
    const res = await request(app).get(`/api/policies/${policyId}/report${query}`).set("Cookie", op.cookie).buffer(true);
    expect(res.status).toBe(200);
    expect(res.text).not.toContain(OPERATOR); // ...but never in the report
    expect(res.text).not.toContain("127.0.0.1");
    expect(res.text).not.toMatch(/ff_session|csrf/i);
  });

  it("FR-6.R9 a viewer gets a generic denial, logged, with no policy data", async () => {
    const viewer = await login(VIEWER);
    const res = await request(app).get(`/api/policies/${policyId}/report`).set("Cookie", viewer.cookie);
    expect(res.status).toBe(403);
    expect(res.body.error).toEqual({ code: "FORBIDDEN", message: expect.any(String) });
    expect(JSON.stringify(res.body)).not.toContain("Flawed");
    const denied = db.prepare("SELECT * FROM audit_events WHERE action = 'authz.deny' AND actor_name = ?").get(VIEWER);
    expect(denied).toBeTruthy();
  });

  it("FR-6.R10 rejects unauthenticated, unknown and malformed requests with stable codes", async () => {
    expect((await request(app).get(`/api/policies/${policyId}/report`)).status).toBe(401);
    const missing = await request(app).get(`/api/policies/${policyId}/report?version=99`).set("Cookie", op.cookie);
    expect(missing.status).toBe(404);
    expect(missing.body.error.code).toBe("NOT_FOUND");
    const bad = await request(app).get(`/api/policies/not-a-uuid/report`).set("Cookie", op.cookie);
    expect(bad.status).toBe(400);
    expect(bad.body.error.code).toBe("VALIDATION_FAILED");
    expect(JSON.stringify(bad.body)).not.toMatch(/at \w+ \(|\.ts:\d+/); // no stack trace
  });
});
