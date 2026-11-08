/**
 * Member A — sanitized analysis report (engine layer).
 * A report turns an analysis result into a human-readable artifact that can be
 * downloaded and verified. User-controlled text (policy and rule names) must be
 * escaped so a report can never carry script into whoever opens it.
 */
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { analyzePolicy, buildReport, normalizePolicy, renderReport, type PolicyReport, type Severity } from "../src/engine/index.js";

const SEVERITY_RANK: Record<Severity, number> = { info: 1, low: 2, medium: 3, high: 4, critical: 5 };

/** A policy with a predictable spread of findings and hostile text in its names. */
const policy = normalizePolicy({
  name: 'Edge <b>test</b> & "co"',
  defaultAction: "deny",
  rules: [
    { id: "r1", name: "Allow SSH from anywhere", action: "allow", protocol: "tcp", src: "any", dst: "any", dstPorts: { from: 22, to: 22 }, enabled: true },
    { id: "r2", name: "Dup SSH <img src=x onerror=alert(1)>", action: "allow", protocol: "tcp", src: "10.0.0.0/24", dst: "any", dstPorts: { from: 22, to: 22 }, enabled: true },
    { id: "r3", name: "Disabled deny", action: "deny", protocol: "tcp", src: "192.168.0.0/16", dst: "any", dstPorts: { from: 80, to: 80 }, enabled: false },
  ],
});

const meta = { version: 3, generatedAt: "2026-11-08T10:00:00.000Z", policyId: "11111111-1111-1111-1111-111111111111" };

function report(): PolicyReport {
  return buildReport(policy, analyzePolicy(policy), meta);
}

describe("buildReport", () => {
  it("summarises the policy, its rules and the findings", () => {
    const analysis = analyzePolicy(policy);
    const r = buildReport(policy, analysis, meta);

    expect(r.schema).toBe("firewall-forge-report/v1");
    expect(r.engineVersion).toBe(analysis.engineVersion);
    expect(r.generatedAt).toBe(meta.generatedAt);
    expect(r.policy).toMatchObject({
      policyId: meta.policyId,
      name: 'Edge <b>test</b> & "co"',
      version: 3,
      defaultAction: "deny",
      ruleCount: 3,
      enabledCount: 2,
      disabledCount: 1,
    });
    expect(r.summary).toEqual(analysis.summary);
    expect(r.totalFindings).toBe(analysis.findings.length);
    expect(r.thresholds).toEqual(analysis.thresholds);
  });

  it("orders findings with the most serious first", () => {
    const ranks = report().findings.map((f) => SEVERITY_RANK[f.severity]);
    const sorted = [...ranks].sort((a, b) => b - a);
    expect(ranks).toEqual(sorted);
    expect(ranks.length).toBeGreaterThan(1); // the fixture really does produce a spread
  });

  it("resolves each finding's rule name, and labels the policy default", () => {
    const r = report();
    const exposed = r.findings.find((f) => f.code === "SENSITIVE_PORT_EXPOSED");
    expect(exposed?.ruleName).toBe("Allow SSH from anywhere");

    // A default-allow policy produces a finding against the synthetic rule id "*".
    const openPolicy = normalizePolicy({ name: "Open", defaultAction: "allow", rules: [] });
    const open = buildReport(openPolicy, analyzePolicy(openPolicy), meta);
    const def = open.findings.find((f) => f.code === "DEFAULT_ALLOW");
    expect(def?.ruleId).toBe("*");
    expect(def?.ruleName).toBe("(policy default)");
  });
});

describe("renderReport html", () => {
  it("escapes hostile names so the report cannot inject markup", () => {
    const html = renderReport(report(), "html").body;

    // The dangerous originals must not appear as live markup...
    expect(html).not.toContain("<b>test</b>");
    expect(html).not.toContain("<img src=x onerror");
    // ...they must appear escaped instead.
    expect(html).toContain("&lt;b&gt;test&lt;/b&gt;");
    expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;");
  });

  it("is a self-contained document that warns the reader to verify it", () => {
    const file = renderReport(report(), "html");
    expect(file.format).toBe("html");
    expect(file.contentType).toBe("text/html; charset=utf-8");
    expect(file.filename).toMatch(/\.html$/);
    expect(file.body).toMatch(/<!doctype html>/i);
    expect(file.body.toLowerCase()).toContain("review");
  });

  it("stamps a content-bound sha-256 that changes when the report changes", () => {
    const a = renderReport(report(), "html");
    const b = renderReport(report(), "html");
    expect(a.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(a.sha256).toBe(b.sha256); // deterministic for the same report
    expect(a.sha256).toBe(createHash("sha256").update(a.body).digest("hex"));

    const later = renderReport(buildReport(policy, analyzePolicy(policy), { ...meta, generatedAt: "2026-11-09T10:00:00.000Z" }), "html");
    expect(later.sha256).not.toBe(a.sha256); // different content, different hash
  });
});

describe("renderReport json", () => {
  it("round-trips the report and hashes the exact bytes served", () => {
    const r = report();
    const file = renderReport(r, "json");
    expect(file.format).toBe("json");
    expect(file.contentType).toBe("application/json; charset=utf-8");
    expect(file.filename).toMatch(/\.json$/);
    expect(JSON.parse(file.body)).toEqual(r);
    expect(file.sha256).toBe(createHash("sha256").update(file.body).digest("hex"));
  });
});
