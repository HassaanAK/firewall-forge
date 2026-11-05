/**
 * Engine tests mapped to the mandatory evaluation cases (T1–T5).
 * Each test name starts with its case id so results can be quoted in the report.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  analyzePolicy,
  detectShadowing,
  diffPolicies,
  exportPolicy,
  normalizePolicy,
  parsePacket,
  simulatePacket,
  type Policy,
} from "../src/engine/index.js";
import { parseCidr, parseIPv4 } from "../src/engine/ip.js";

const fixture = (name: string): Policy =>
  normalizePolicy(JSON.parse(readFileSync(new URL(`../../fixtures/${name}`, import.meta.url), "utf8")));

const rule = (over: Partial<Policy["rules"][number]> & { id: string }) => ({
  name: over.id,
  action: "allow" as const,
  protocol: "tcp" as const,
  src: "any",
  dst: "any",
  dstPorts: null,
  enabled: true,
  ...over,
});

describe("T1 first-match behaviour", () => {
  const policy = normalizePolicy({
    name: "t1",
    defaultAction: "deny",
    rules: [
      rule({ id: "deny-host", action: "deny", src: "10.0.0.5" }),
      rule({ id: "allow-net", action: "allow", src: "10.0.0.0/24" }),
    ],
  });

  it("T1.1 earlier deny wins over later allow", () => {
    const r = simulatePacket(policy, parsePacket({ protocol: "tcp", src: "10.0.0.5", dst: "1.2.3.4", dstPort: 80 }));
    expect(r.decision).toBe("deny");
    expect(r.matchedRuleId).toBe("deny-host");
    expect(r.trace).toHaveLength(1); // evaluation stops at first match
  });

  it("T1.2 falls through to the next rule", () => {
    const r = simulatePacket(policy, parsePacket({ protocol: "tcp", src: "10.0.0.6", dst: "1.2.3.4", dstPort: 80 }));
    expect(r.decision).toBe("allow");
    expect(r.matchedRuleId).toBe("allow-net");
    expect(r.trace[0].reason).toMatch(/src 10\.0\.0\.6 not in 10\.0\.0\.5/);
  });

  it("T1.3 default action applies when nothing matches", () => {
    const r = simulatePacket(policy, parsePacket({ protocol: "tcp", src: "8.8.8.8", dst: "1.2.3.4", dstPort: 80 }));
    expect(r.decision).toBe("deny");
    expect(r.matchedRuleId).toBeNull();
  });

  it("T1.4 disabled rules are skipped", () => {
    const p = { ...policy, rules: policy.rules.map((r) => (r.id === "deny-host" ? { ...r, enabled: false } : r)) };
    const r = simulatePacket(p, parsePacket({ protocol: "tcp", src: "10.0.0.5", dst: "1.2.3.4", dstPort: 80 }));
    expect(r.matchedRuleId).toBe("allow-net");
  });
});

describe("T2 overlapping networks", () => {
  it("T2.1 partial overlap with opposite actions is a CONFLICT", () => {
    const policy = normalizePolicy({
      name: "t2",
      defaultAction: "deny",
      rules: [
        rule({ id: "a", action: "allow", src: "10.0.0.0/24", dstPorts: { from: 80, to: 90 } }),
        rule({ id: "b", action: "deny", src: "10.0.0.128/25", dstPorts: { from: 85, to: 100 } }),
      ],
    });
    const f = detectShadowing(policy);
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ code: "CONFLICT", ruleId: "b", relatedRuleId: "a" });
  });

  it("T2.2 disjoint networks produce no finding", () => {
    const policy = normalizePolicy({
      name: "t2b",
      defaultAction: "deny",
      rules: [
        rule({ id: "a", action: "allow", src: "10.0.0.0/25" }),
        rule({ id: "b", action: "deny", src: "10.0.0.128/25" }),
      ],
    });
    expect(detectShadowing(policy)).toEqual([]);
  });
});

describe("T3 unreachable rules", () => {
  const f = detectShadowing(fixture("flawed-policy.json"));

  it("T3.1 detects a shadowed rule with the shadowing rule as evidence", () => {
    expect(f).toContainEqual(expect.objectContaining({ code: "SHADOWED", ruleId: "f2", relatedRuleId: "f1" }));
  });

  it("T3.2 detects a redundant rule", () => {
    expect(f).toContainEqual(expect.objectContaining({ code: "REDUNDANT", ruleId: "f3", relatedRuleId: "f1" }));
  });

  it("T3.3 the sample policy has no unreachable rules", () => {
    const sample = detectShadowing(fixture("sample-policy.json"));
    expect(sample.filter((x) => x.code !== "CONFLICT")).toEqual([]);
  });
});

describe("T4 IPv4 edge cases", () => {
  it.each(["0.0.0.0", "255.255.255.255", "10.0.0.0"])("T4.1 accepts %s", (ip) => {
    expect(() => parseIPv4(ip)).not.toThrow();
  });

  it.each(["256.0.0.1", "10.0.0", "10.0.0.0.1", "010.0.0.1", "1.2.3.-4", "a.b.c.d", ""])(
    "T4.2 rejects %s",
    (ip) => {
      expect(() => parseIPv4(ip)).toThrow();
    },
  );

  it("T4.3 /0 and /32 boundaries", () => {
    expect(parseCidr("0.0.0.0/0")).toMatchObject({ start: 0, end: 4294967295, canonical: "any" });
    expect(parseCidr("192.168.1.1/32")).toMatchObject({ start: parseIPv4("192.168.1.1"), canonical: "192.168.1.1" });
  });

  it("T4.4 rejects CIDR with host bits set and suggests the fix", () => {
    expect(() => parseCidr("10.0.0.1/8")).toThrow(/did you mean 10\.0\.0\.0\/8/);
  });

  it("T4.5 rejects prefix > 32", () => {
    expect(() => parseCidr("10.0.0.0/33")).toThrow();
  });

  it("T4.5b rejects a prefix with a leading zero", () => {
    expect(() => parseCidr("10.0.0.0/08")).toThrow(/invalid prefix/);
  });

  it("T4.6 last address of a range matches, next one does not", () => {
    const p = normalizePolicy({ name: "t4", defaultAction: "deny", rules: [rule({ id: "x", dst: "10.0.0.0/30" })] });
    const hit = simulatePacket(p, parsePacket({ protocol: "tcp", src: "1.1.1.1", dst: "10.0.0.3", dstPort: 1 }));
    const miss = simulatePacket(p, parsePacket({ protocol: "tcp", src: "1.1.1.1", dst: "10.0.0.4", dstPort: 1 }));
    expect(hit.decision).toBe("allow");
    expect(miss.decision).toBe("deny");
  });
});

describe("T5 regression suite", () => {
  it("T5.1 sample policy: no critical findings", () => {
    expect(analyzePolicy(fixture("sample-policy.json")).summary.critical).toBe(0);
  });

  it("T5.2 flawed policy: every seeded mistake is found with a specific code", () => {
    const codes = analyzePolicy(fixture("flawed-policy.json")).findings.map((f) => `${f.code}:${f.ruleId}`);
    expect(codes).toEqual(
      expect.arrayContaining([
        "SHADOWED:f2",
        "REDUNDANT:f3",
        "SENSITIVE_PORT_EXPOSED:f4",
        "ALLOW_ALL:f5",
        "DEFAULT_ALLOW:*",
        "BROAD_NETWORK:f1",
      ]),
    );
  });

  it("T5.3 version diff reports added, removed, modified and moved rules", () => {
    const v1 = fixture("sample-policy.json");
    const v2: Policy = {
      ...v1,
      rules: [
        { ...v1.rules[1] },
        { ...v1.rules[0], dstPorts: { from: 22, to: 23 } },
        rule({ id: "new", action: "deny", src: "1.2.3.4" }),
        v1.rules[3],
      ],
    };
    const d = diffPolicies(v1, v2);
    expect(d.added.map((r) => r.id)).toEqual(["new"]);
    expect(d.removed.map((r) => r.id)).toEqual(["r3"]);
    expect(d.modified).toEqual([
      { ruleId: "r1", fields: [{ field: "dstPorts", before: { from: 22, to: 22 }, after: { from: 22, to: 23 } }] },
    ]);
    expect(d.moved.map((m) => m.ruleId).sort()).toEqual(["r1", "r2"]);
  });

  it("T5.4 export is deterministic and hashed", () => {
    const p = fixture("sample-policy.json");
    const a = exportPolicy(p, "json", { version: 1 });
    const b = exportPolicy(p, "json", { version: 1 });
    expect(a.sha256).toBe(b.sha256);
    expect(exportPolicy(p, "iptables", { version: 1 }).body).toContain("-A FORWARD -p tcp -s 10.10.0.0/24 -d 10.20.0.10 --dport 22");
  });

  const hints = (rules: Parameters<typeof rule>[0][]) =>
    analyzePolicy(normalizePolicy({ name: "hints", defaultAction: "deny", rules: rules.map(rule) })).findings;

  it("T5.6 an explicit full port range is ALLOW_ALL, not just a wide range", () => {
    const f = hints([{ id: "a", dstPorts: { from: 1, to: 65535 } }]);
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ code: "ALLOW_ALL", severity: "critical", ruleId: "a" });
    expect(f[0].message).toContain("all TCP traffic");
  });

  it("T5.7 splitting 'any' into two /1 ranges does not hide an exposed sensitive port", () => {
    const ssh = { dstPorts: { from: 22, to: 22 } };
    const f = hints([{ id: "low", src: "0.0.0.0/1", ...ssh }, { id: "high", src: "128.0.0.0/1", ...ssh }]);
    const exposed = f.filter((x) => x.code === "SENSITIVE_PORT_EXPOSED");
    expect(exposed.map((x) => x.ruleId)).toEqual(["low", "high"]);
    expect(exposed[0]).toMatchObject({ severity: "medium" });
    expect(exposed[0].message).toContain("0.0.0.0/1");
  });

  it("T5.8 a source inside the broad threshold is not reported as exposed", () => {
    const f = hints([{ id: "a", src: "10.0.0.0/16", dstPorts: { from: 22, to: 22 } }]);
    expect(f.filter((x) => x.code === "SENSITIVE_PORT_EXPOSED")).toEqual([]);
  });

  it("T5.9 sensitive ports respect the service protocol", () => {
    const exposed = (protocol: "tcp" | "udp", port: number) =>
      hints([{ id: "a", protocol, dst: "10.0.0.1", dstPorts: { from: port, to: port } }]).filter(
        (x) => x.code === "SENSITIVE_PORT_EXPOSED",
      );
    expect(exposed("udp", 22)).toEqual([]); // SSH is TCP only
    expect(exposed("udp", 3389)).toHaveLength(1); // RDP also runs over UDP
    expect(exposed("tcp", 22)).toHaveLength(1);
  });

  it("T5.5 rejects malformed policy input", () => {
    expect(() => normalizePolicy({ name: "x", defaultAction: "deny", rules: [rule({ id: "a" }), rule({ id: "a" })] })).toThrow(/duplicate/);
    expect(() => normalizePolicy({ name: "x\nINJECT", defaultAction: "deny", rules: [] })).toThrow();
    expect(() => normalizePolicy({ name: "x", defaultAction: "deny", rules: [], extra: 1 })).toThrow();
    expect(() => normalizePolicy({ name: "x", defaultAction: "deny", rules: [rule({ id: "a", protocol: "icmp", dstPorts: { from: 1, to: 2 } })] })).toThrow();
  });
});
