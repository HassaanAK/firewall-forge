/**
 * T3 (continued): rules made unreachable by the *union* of earlier rules.
 * Test names start with their case id so results can be quoted in the report.
 */
import { describe, expect, it } from "vitest";
import { analyzePolicy, detectShadowing, normalizePolicy, parsePacket, simulatePacket, type Policy } from "../src/engine/index.js";
import { compileRules } from "../src/engine/compiled.js";
import { unionCoverage } from "../src/engine/coverage.js";
import { formatIPv4 } from "../src/engine/ip.js";
import { findingKey, oracleOrderFindings } from "./helpers/oracle.js";

type RuleInput = Partial<Policy["rules"][number]> & { id: string };

const rule = (over: RuleInput) => ({
  name: over.id,
  action: "allow" as const,
  protocol: "tcp" as const,
  src: "any",
  dst: "any",
  dstPorts: null,
  enabled: true,
  ...over,
});

const policyOf = (...rules: RuleInput[]): Policy =>
  normalizePolicy({ name: "union", defaultAction: "deny", rules: rules.map(rule) });

const unreachable = (p: Policy) => detectShadowing(p).filter((f) => f.code === "SHADOWED" || f.code === "REDUNDANT");

describe("T3 unreachable rules: union of earlier rules", () => {
  it("T3.4 two /25 denies together shadow a later /24 allow", () => {
    const f = unreachable(
      policyOf(
        { id: "lo", action: "deny", src: "10.0.0.0/25" },
        { id: "hi", action: "deny", src: "10.0.0.128/25" },
        { id: "web", action: "allow", src: "10.0.0.0/24", dstPorts: { from: 443, to: 443 } },
      ),
    );
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({
      code: "SHADOWED",
      severity: "high",
      ruleId: "web",
      relatedRuleId: "lo",
      relatedRuleIds: ["lo", "hi"],
    });
    expect(f[0].message).toMatch(/together, rules #1 "lo" \(deny\) and #2 "hi" \(deny\)/);
  });

  it("T3.5 split port ranges with the same action make a later rule REDUNDANT", () => {
    const f = unreachable(
      policyOf(
        { id: "low-ports", dstPorts: { from: 1, to: 1023 } },
        { id: "high-ports", dstPorts: { from: 1024, to: 65535 } },
        { id: "all-ports" },
      ),
    );
    expect(f).toEqual([
      expect.objectContaining({ code: "REDUNDANT", severity: "low", ruleId: "all-ports", relatedRuleIds: ["low-ports", "high-ports"] }),
    ]);
  });

  it("T3.6 mixed actions in the covering rules are reported as SHADOWED", () => {
    const f = unreachable(
      policyOf(
        { id: "allow-lo", action: "allow", dst: "192.168.0.0/24" },
        { id: "deny-hi", action: "deny", dst: "192.168.1.0/24" },
        { id: "allow-both", action: "allow", dst: "192.168.0.0/23" },
      ),
    );
    expect(f).toEqual([expect.objectContaining({ code: "SHADOWED", ruleId: "allow-both", relatedRuleIds: ["allow-lo", "deny-hi"] })]);
  });

  it("T3.7 three rules across different dimensions cover a later rule", () => {
    // src split in half, and the second half is itself split by port.
    const f = unreachable(
      policyOf(
        { id: "a", action: "deny", src: "10.0.0.0/25" },
        { id: "b", action: "deny", src: "10.0.0.128/25", dstPorts: { from: 1, to: 1000 } },
        { id: "c", action: "deny", src: "10.0.0.128/25", dstPorts: { from: 1001, to: 65535 } },
        { id: "target", action: "allow", src: "10.0.0.0/24" },
      ),
    );
    expect(f).toEqual([expect.objectContaining({ code: "SHADOWED", ruleId: "target", relatedRuleIds: ["a", "b", "c"] })]);
  });

  it("T3.8 tcp + udp + icmp rules together cover a later 'any protocol' rule", () => {
    const f = unreachable(
      policyOf(
        { id: "t", protocol: "tcp", dst: "10.1.0.0/16" },
        { id: "u", protocol: "udp", dst: "10.1.0.0/16" },
        { id: "i", protocol: "icmp", dst: "10.1.0.0/16" },
        { id: "any", protocol: "any", dst: "10.1.2.0/24" },
      ),
    );
    expect(f).toEqual([expect.objectContaining({ code: "REDUNDANT", ruleId: "any", relatedRuleIds: ["t", "u", "i"] })]);
  });

  describe("T3.9 near misses are not reported as unreachable", () => {
    it("a one-address gap in the source range", () => {
      const p = policyOf(
        { id: "lo", action: "deny", src: "10.0.0.0/25" },
        { id: "hi", action: "deny", src: "10.0.0.128/26" }, // .192-.255 left uncovered
        { id: "web", action: "allow", src: "10.0.0.0/24" },
      );
      expect(unreachable(p)).toEqual([]);
      // Instead, the partial overlaps with opposite action are CONFLICTs.
      expect(detectShadowing(p).map((f) => `${f.code}:${f.ruleId}<${f.relatedRuleId}`)).toEqual(["CONFLICT:web<lo", "CONFLICT:web<hi"]);
    });

    it("a one-port gap", () => {
      const p = policyOf(
        { id: "below", dstPorts: { from: 1, to: 442 } },
        { id: "above", dstPorts: { from: 444, to: 65535 } },
        { id: "all" },
      );
      expect(unreachable(p)).toEqual([]);
    });

    it("a missing protocol", () => {
      const p = policyOf({ id: "t", protocol: "tcp" }, { id: "u", protocol: "udp" }, { id: "any", protocol: "any" });
      expect(unreachable(p)).toEqual([]);
    });

    it("a disabled covering rule does not count", () => {
      const p = policyOf(
        { id: "lo", action: "deny", src: "10.0.0.0/25" },
        { id: "hi", action: "deny", src: "10.0.0.128/25", enabled: false },
        { id: "web", action: "allow", src: "10.0.0.0/24" },
      );
      expect(unreachable(p)).toEqual([]);
    });

    it("a covering rule placed after the target does not count", () => {
      const p = policyOf(
        { id: "lo", action: "deny", src: "10.0.0.0/25" },
        { id: "web", action: "allow", src: "10.0.0.0/24" },
        { id: "hi", action: "deny", src: "10.0.0.128/25" },
      );
      expect(unreachable(p).map((f) => f.ruleId)).toEqual(["hi"]); // hi is covered by web, not the other way round
    });
  });

  it("T3.10 single-rule coverage keeps its original single-rule evidence", () => {
    const f = unreachable(policyOf({ id: "all", action: "deny" }, { id: "web", dstPorts: { from: 443, to: 443 } }));
    expect(f).toEqual([expect.objectContaining({ code: "SHADOWED", ruleId: "web", relatedRuleId: "all", relatedRuleIds: ["all"] })]);
  });

  it("T3.11 a hostile policy hits the work limit and says so instead of guessing", () => {
    // 499 scattered single-host rules carve a broad target into many pieces.
    const holes: RuleInput[] = Array.from({ length: 499 }, (_, i) => ({
      id: `h${i}`,
      src: formatIPv4(Math.floor(((i * 2654435761) >>> 0) / 256) * 256),
      dst: formatIPv4(((i * 40503 + 7) * 65599) >>> 0),
      dstPorts: { from: 1 + ((i * 97) % 60000), to: 1 + ((i * 97) % 60000) },
    }));
    const p = policyOf(...holes, { id: "target", action: "deny" });

    const started = performance.now();
    const f = detectShadowing(p);
    const elapsed = performance.now() - started;

    expect(f).toContainEqual(expect.objectContaining({ code: "UNION_CHECK_LIMIT", severity: "info", ruleId: "target" }));
    expect(elapsed).toBeLessThan(5000);
  });
});

/** Small deterministic PRNG so the property test is repeatable. */
function mulberry32(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) >>> 0;
    let t = seed;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe("T3.12 union findings agree with the packet simulator", () => {
  // Rules drawn from a small space (10.0.0.0/29, ports 1-8) so random policies
  // produce plenty of overlaps, coverage and near misses.
  const POOL = 8;
  const PORTS = 8;
  const cidrs = ["10.0.0.0/29", "10.0.0.0/30", "10.0.0.4/30", "10.0.0.0/31", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/31", "10.0.0.3", "10.0.0.5"];
  const protocols = ["tcp", "udp", "icmp", "any"] as const;

  /**
   * Every packet in the small space. Rule ports are always inside 1-8 or "any",
   * so port 9 stands for every port 9-65535 and the check is exhaustive.
   */
  const allPackets = () => {
    const out: ReturnType<typeof parsePacket>[] = [];
    for (let s = 0; s < POOL; s++)
      for (let d = 0; d < POOL; d++) {
        out.push(parsePacket({ protocol: "icmp", src: `10.0.0.${s}`, dst: `10.0.0.${d}` }));
        for (const protocol of ["tcp", "udp"] as const)
          for (let port = 1; port <= PORTS + 1; port++) out.push(parsePacket({ protocol, src: `10.0.0.${s}`, dst: `10.0.0.${d}`, dstPort: port }));
      }
    return out;
  };

  it("never flags a rule the simulator can reach, and finds every rule it cannot", () => {
    const rand = mulberry32(20261106);
    const pick = <T,>(xs: readonly T[]) => xs[Math.floor(rand() * xs.length)];
    const packets = allPackets();
    let falsePositives = 0;
    let falseNegatives = 0;
    let unreachableSeen = 0;

    for (let trial = 0; trial < 100; trial++) {
      const rules: RuleInput[] = Array.from({ length: 2 + Math.floor(rand() * 5) }, (_, i) => {
        const from = 1 + Math.floor(rand() * PORTS);
        const to = from + Math.floor(rand() * (PORTS - from + 1));
        const protocol = pick(protocols);
        const hasPorts = (protocol === "tcp" || protocol === "udp") && rand() < 0.7; // validation: ports only on tcp/udp
        return {
          id: `r${i}`,
          action: rand() < 0.5 ? "allow" : "deny",
          protocol,
          src: pick(cidrs),
          dst: pick(cidrs),
          dstPorts: hasPorts ? { from, to } : null,
        };
      });
      const p = policyOf(...rules);
      const flagged = new Set(unreachable(p).map((f) => f.ruleId));

      // Reachable in the test space = the simulator picks it for some packet.
      const reached = new Set(packets.map((pkt) => simulatePacket(p, pkt).matchedRuleId));

      for (const r of p.rules) {
        if (flagged.has(r.id)) {
          unreachableSeen++;
          if (reached.has(r.id)) falsePositives++;
        } else if (!reached.has(r.id)) {
          falseNegatives++;
        }
      }
    }

    expect(unreachableSeen).toBeGreaterThan(20); // the test really exercised coverage
    expect(falsePositives).toBe(0);
    expect(falseNegatives).toBe(0);
  }, 30_000);
});

describe("unionCoverage helper", () => {
  it("returns too-complex when the work budget is tiny", () => {
    const c = compileRules(policyOf({ id: "a", src: "10.0.0.0/25" }, { id: "b", src: "10.0.0.128/25" }, { id: "t", src: "10.0.0.0/24" }).rules);
    expect(unionCoverage(c[2], c.slice(0, 2), { left: 1 })).toEqual({ status: "too-complex" });
    expect(unionCoverage(c[2], c.slice(0, 2)).status).toBe("covered");
  });

  it("is used by analyzePolicy so the findings reach the API", () => {
    const res = analyzePolicy(
      policyOf({ id: "lo", action: "deny", src: "10.0.0.0/25" }, { id: "hi", action: "deny", src: "10.0.0.128/25" }, { id: "web", src: "10.0.0.0/24" }),
    );
    expect(res.findings).toContainEqual(expect.objectContaining({ code: "SHADOWED", ruleId: "web" }));
  });
});

describe("T2 overlapping networks: conflicts only where the earlier rule really decides", () => {
  it("T2.3 no CONFLICT when rules above already take all the shared traffic", () => {
    const p = policyOf(
      { id: "r1", action: "allow", src: "10.50.0.0/25", dstPorts: { from: 80, to: 80 } },
      { id: "r2", action: "deny", src: "10.50.0.0/24", dstPorts: { from: 80, to: 80 } },
      { id: "r3", action: "allow", src: "10.50.0.0/25", dstPorts: { from: 80, to: 90 } },
    );
    const keys = detectShadowing(p).map((f) => `${f.code}:${f.ruleId}<${f.relatedRuleId}`);
    expect(keys).toEqual(["CONFLICT:r2<r1"]); // not CONFLICT:r3<r2
  });

  it("T2.4 a CONFLICT is still reported when only part of the shared traffic is taken above", () => {
    const p = policyOf(
      { id: "r1", action: "allow", src: "10.50.0.0/26", dstPorts: { from: 80, to: 80 } },
      { id: "r2", action: "deny", src: "10.50.0.0/24", dstPorts: { from: 80, to: 80 } },
      { id: "r3", action: "allow", src: "10.50.0.0/25", dstPorts: { from: 80, to: 90 } },
    );
    // r2 still decides 10.50.0.64/26 port 80, which r3 would allow.
    expect(detectShadowing(p).map((f) => `${f.code}:${f.ruleId}<${f.relatedRuleId}`)).toEqual(["CONFLICT:r2<r1", "CONFLICT:r3<r2"]);
  });

  it("T2.5 a hostile policy of 500 overlapping rules finishes quickly", () => {
    const rules: RuleInput[] = Array.from({ length: 500 }, (_, i) => ({
      id: `x${i}`,
      action: i % 2 ? "deny" : "allow",
      src: i < 250 ? `10.${i}.0.0/16` : "10.0.0.0/8", // every rule overlaps many others
      dstPorts: { from: 1 + (i % 50), to: 1000 + i },
    }));
    const started = performance.now();
    detectShadowing(policyOf(...rules));
    expect(performance.now() - started).toBeLessThan(5000);
  }, 30_000);
});

describe("T3.13 all order findings agree with the brute-force oracle", () => {
  it("SHADOWED, REDUNDANT and CONFLICT match first-match ground truth on 300 random policies", () => {
    const rand = mulberry32(7);
    const pick = <T,>(xs: readonly T[]) => xs[Math.floor(rand() * xs.length)];
    const cidrs = ["any", "10.0.0.0/8", "10.0.0.0/16", "10.0.0.0/24", "10.0.0.0/25", "10.0.0.128/25", "10.0.0.0/26", "10.0.0.64/26", "10.0.0.7", "10.1.0.0/16"];
    const protocols = ["tcp", "udp", "icmp", "any"] as const;
    let mismatches = 0;
    let conflictsSeen = 0;

    for (let trial = 0; trial < 300; trial++) {
      const rules: RuleInput[] = Array.from({ length: 2 + Math.floor(rand() * 7) }, (_, i) => {
        const protocol = pick(protocols);
        const from = 1 + Math.floor(rand() * 100);
        return {
          id: `r${i}`,
          action: rand() < 0.5 ? "allow" : "deny",
          protocol,
          src: pick(cidrs),
          dst: pick(cidrs),
          dstPorts: (protocol === "tcp" || protocol === "udp") && rand() < 0.7 ? { from, to: from + Math.floor(rand() * 100) } : null,
          enabled: rand() > 0.1,
        };
      });
      const p = policyOf(...rules);
      const engine = detectShadowing(p).map(findingKey).sort();
      const truth = oracleOrderFindings(p);
      conflictsSeen += truth.filter((k) => k.startsWith("CONFLICT")).length;
      if (JSON.stringify(engine) !== JSON.stringify(truth)) {
        mismatches++;
        if (mismatches <= 2) console.log(JSON.stringify({ rules: p.rules.map((r) => [r.id, r.action, r.protocol, r.src, r.dst, r.dstPorts && `${r.dstPorts.from}-${r.dstPorts.to}`, r.enabled]), engine, truth }));
      }
    }

    expect(conflictsSeen).toBeGreaterThan(50); // the test really exercised conflicts
    expect(mismatches).toBe(0);
  }, 60_000);
});
