/**
 * Unit tests for the dashboard's views of stored results: status, filters and
 * comparison. They only read engine output; no security decision is made here.
 */
import { describe, expect, it } from "vitest";
import type { Finding } from "./api";
import {
  analysisStatus,
  chronological,
  compareAnalyses,
  compareSimulations,
  filterFindings,
  filterHistory,
  findingKey,
  NO_FINDING_FILTER,
  sortBySeverity,
  summarizeResult,
  type AnalysisOutput,
  type Severity,
  type StoredResult,
} from "./results";

const f = (code: string, severity: Severity, ruleId: string, extra: Partial<Finding> = {}): Finding => ({
  code,
  severity,
  ruleId,
  message: `Rule ${ruleId} ${code}`,
  recommendation: `Fix ${ruleId}`,
  ...extra,
});

const summaryOf = (findings: Finding[]) => {
  const s = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
  for (const x of findings) s[x.severity]++;
  return s;
};
const analysis = (findings: Finding[], thresholds = { broadPrefix: 16, widePortCount: 100 }): AnalysisOutput => ({
  findings,
  summary: summaryOf(findings),
  engineVersion: "0.1.0",
  thresholds,
});

describe("Dashboard: analysis status", () => {
  it("flags critical or high findings as needing action", () => {
    expect(analysisStatus(summaryOf([f("ALLOW_ALL", "critical", "r1")]))).toEqual({ label: "Action needed", tone: "bad" });
    expect(analysisStatus(summaryOf([f("SHADOWED", "high", "r2")])).tone).toBe("bad");
  });
  it("asks for review on medium or low only", () => {
    expect(analysisStatus(summaryOf([f("REDUNDANT", "low", "r2")]))).toEqual({ label: "Review recommended", tone: "warn" });
  });
  it("shows a clean sample as no issues, with no unjustified warning", () => {
    expect(analysisStatus(summaryOf([]))).toEqual({ label: "No issues found", tone: "ok" });
    expect(analysisStatus(summaryOf([f("UNION_CHECK_LIMIT", "info", "r9")])).tone).toBe("ok");
  });
});

describe("Dashboard: finding filters", () => {
  const findings = [
    f("BROAD_NETWORK", "medium", "r1"),
    f("SHADOWED", "high", "r3", { relatedRuleId: "r1", relatedRuleIds: ["r1", "r2"] }),
    f("REDUNDANT", "low", "r4"),
    f("SENSITIVE_PORT_EXPOSED", "high", "r1", { message: "exposes SSH (port 22)" }),
  ];

  it("returns everything with no filter", () => {
    expect(filterFindings(findings, NO_FINDING_FILTER)).toHaveLength(4);
  });
  it("filters by several severities", () => {
    expect(filterFindings(findings, { ...NO_FINDING_FILTER, severities: ["high", "low"] }).map((x) => x.ruleId)).toEqual(["r3", "r4", "r1"]);
  });
  it("filters by code", () => {
    expect(filterFindings(findings, { ...NO_FINDING_FILTER, code: "SHADOWED" })).toHaveLength(1);
  });
  it("searches rule ids, including related rules, and text", () => {
    expect(filterFindings(findings, { ...NO_FINDING_FILTER, text: "r2" }).map((x) => x.code)).toEqual(["SHADOWED"]);
    expect(filterFindings(findings, { ...NO_FINDING_FILTER, text: "ssh" }).map((x) => x.code)).toEqual(["SENSITIVE_PORT_EXPOSED"]);
  });
  it("combines filters", () => {
    expect(filterFindings(findings, { severities: ["high"], code: "", text: "r1" }).map((x) => x.code)).toEqual(["SHADOWED", "SENSITIVE_PORT_EXPOSED"]);
  });
  it("sorts most severe first and keeps engine order within a severity", () => {
    expect(sortBySeverity(findings).map((x) => `${x.severity}:${x.ruleId}`)).toEqual(["high:r3", "high:r1", "medium:r1", "low:r4"]);
  });
});

describe("Dashboard: comparing two analyses", () => {
  it("lists new, resolved and unchanged findings", () => {
    const a = analysis([f("SHADOWED", "high", "r3", { relatedRuleId: "r1" }), f("BROAD_NETWORK", "medium", "r1")]);
    const b = analysis([f("BROAD_NETWORK", "medium", "r1"), f("WIDE_PORT_RANGE", "medium", "r2")]);
    const c = compareAnalyses({ version: 1, output: a }, { version: 2, output: b });
    expect(c.added.map((x) => x.code)).toEqual(["WIDE_PORT_RANGE"]);
    expect(c.resolved.map((x) => x.code)).toEqual(["SHADOWED"]);
    expect(c.unchanged.map((x) => x.code)).toEqual(["BROAD_NETWORK"]);
  });

  it("treats a finding as the same after its rule moves (rule numbers change, ids do not)", () => {
    const before = f("SHADOWED", "high", "r3", { relatedRuleId: "r1", message: 'Rule #3 "x" is unreachable', recommendation: "Move rule #3 above rule #1" });
    const after = { ...before, message: 'Rule #4 "x" is unreachable', recommendation: "Move rule #4 above rule #2" };
    expect(findingKey(before)).toBe(findingKey(after));
  });

  it("keeps two findings on the same rule apart (e.g. SSH and RDP exposed)", () => {
    const ssh = f("SENSITIVE_PORT_EXPOSED", "high", "r1", { recommendation: "Restrict SSH to an admin network or VPN range." });
    const rdp = f("SENSITIVE_PORT_EXPOSED", "high", "r1", { recommendation: "Restrict RDP to an admin network or VPN range." });
    const c = compareAnalyses({ version: 1, output: analysis([ssh, rdp]) }, { version: 1, output: analysis([rdp]) });
    expect(c.resolved).toEqual([ssh]);
    expect(c.unchanged).toEqual([rdp]);
  });

  it("shows an admin's threshold change next to its effect on the same version", () => {
    const a = analysis([], { broadPrefix: 16, widePortCount: 100 });
    const b = analysis([f("BROAD_NETWORK", "medium", "r2")], { broadPrefix: 24, widePortCount: 100 });
    const c = compareAnalyses({ version: 3, output: a }, { version: 3, output: b });
    const changed = c.settings.filter((s) => s.changed).map((s) => s.label);
    expect(changed).toEqual(["Broad network threshold", "Medium findings"]);
    expect(c.settings.find((s) => s.label === "Broad network threshold")).toMatchObject({ a: "/16", b: "/24" });
  });
});

describe("Dashboard: comparing two simulations", () => {
  const sim = (decision: "allow" | "deny", matchedRuleId: string | null, trace = 1) => ({
    decision,
    matchedRuleId,
    matchedRuleIndex: matchedRuleId ? 0 : null,
    explanation: "",
    trace: Array.from({ length: trace }, (_, i) => ({ ruleId: `r${i + 1}`, index: i, matched: false, reason: "" })),
    engineVersion: "0.1.0",
  });
  const packet = { protocol: "tcp" as const, src: "10.10.0.5", dst: "10.20.0.10", dstPort: 22 };

  it("shows a changed decision for the same packet across versions", () => {
    const c = compareSimulations({ version: 1, input: packet, output: sim("allow", "r1") }, { version: 2, input: packet, output: sim("deny", null, 3) });
    expect(c.samePacket).toBe(true);
    expect(c.rows.filter((r) => r.changed).map((r) => r.label)).toEqual(["Policy version", "Decision", "Decided by", "Rules checked"]);
    expect(c.rows.find((r) => r.label === "Decided by")?.b).toBe("default action");
  });

  it("notices when the packets differ", () => {
    const c = compareSimulations({ version: 1, input: packet, output: sim("allow", "r1") }, { version: 1, input: { ...packet, dstPort: 23 }, output: sim("allow", "r1") });
    expect(c.samePacket).toBe(false);
  });
});

describe("Dashboard: history", () => {
  const base = { engineVersion: "0.1.0", createdBy: "operator" };
  const results: StoredResult[] = [
    { ...base, id: "c", version: 2, kind: "simulation", createdAt: "2026-11-08 10:00:02", input: { protocol: "icmp", src: "10.0.0.1", dst: "10.0.0.2" }, output: { decision: "deny", matchedRuleId: null, matchedRuleIndex: null, explanation: "", trace: [], engineVersion: "0.1.0" } },
    { ...base, id: "b", version: 2, kind: "analysis", createdAt: "2026-11-08 10:00:01", input: null, output: analysis([f("REDUNDANT", "low", "r4")]) },
    { ...base, id: "a", version: 1, kind: "analysis", createdAt: "2026-11-08 10:00:01", input: null, output: analysis([]) },
  ];

  it("filters by kind and version", () => {
    expect(filterHistory(results, { kind: "analysis", version: 0 }).map((r) => r.id)).toEqual(["b", "a"]);
    expect(filterHistory(results, { kind: "", version: 2 }).map((r) => r.id)).toEqual(["c", "b"]);
  });

  it("summarizes each result in one line", () => {
    expect(summarizeResult(results[0])).toBe("icmp 10.0.0.1 → 10.0.0.2 = DENY (default action)");
    expect(summarizeResult(results[1])).toBe("1 low");
    expect(summarizeResult(results[2])).toBe("no findings");
  });

  it("orders a pair older first, using list position when timestamps tie", () => {
    const idx = (r: StoredResult) => results.indexOf(r);
    expect(chronological(results[0], results[2], idx).map((r) => r.id)).toEqual(["a", "c"]);
    expect(chronological(results[1], results[2], idx).map((r) => r.id)).toEqual(["a", "b"]);
  });
});
