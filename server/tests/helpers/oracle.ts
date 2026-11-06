/**
 * Test helpers: an independent brute-force oracle for order-dependent findings
 * (SHADOWED / REDUNDANT / CONFLICT), used to check labels and engine output.
 */
import { simulatePacket, type Finding, type Packet, type Policy } from "../../src/engine/index.js";
import { compileRules, protocolCovers, type CompiledRule } from "../../src/engine/compiled.js";
import { formatIPv4 } from "../../src/engine/ip.js";

/** "CODE:rule" for most findings, "CONFLICT:rule<other" since a conflict is about a pair. */
export function findingKey(f: Finding): string {
  return f.code === "CONFLICT" ? `${f.code}:${f.ruleId}<${f.relatedRuleId}` : `${f.code}:${f.ruleId}`;
}

// ---------------------------------------------------------------------------
// Brute-force oracle for order-dependent findings.
// ---------------------------------------------------------------------------

/** One representative per interval between rule boundaries: every value in a cell behaves the same. */
function representatives(ranges: { lo: number; hi: number }[], min: number, max: number): number[] {
  const points = new Set<number>([min]);
  for (const { lo, hi } of ranges) {
    if (lo >= min && lo <= max) points.add(lo);
    if (hi + 1 <= max) points.add(hi + 1);
  }
  return [...points].sort((a, b) => a - b);
}

function matches(c: CompiledRule, p: { protocol: Packet["protocol"]; src: number; dst: number; port: number }): boolean {
  return (
    protocolCovers(c.rule.protocol, p.protocol) &&
    p.src >= c.src.start && p.src <= c.src.end &&
    p.dst >= c.dst.start && p.dst <= c.dst.end &&
    (p.protocol === "icmp" || c.rule.dstPorts === null || (p.port >= c.ports.from && p.port <= c.ports.to))
  );
}

/** Ground truth for SHADOWED / REDUNDANT / CONFLICT, from first-match semantics only. */
export function oracleOrderFindings(policy: Policy): string[] {
  const rules = compileRules(policy.rules);
  const srcs = representatives(rules.map((c) => ({ lo: c.src.start, hi: c.src.end })), 0, 2 ** 32 - 1);
  const dsts = representatives(rules.map((c) => ({ lo: c.dst.start, hi: c.dst.end })), 0, 2 ** 32 - 1);
  const ports = representatives(rules.map((c) => ({ lo: c.ports.from, hi: c.ports.to })), 1, 65535);

  const firstWins = new Set<string>(); // rule ids that are the first match for some packet
  const decidedFor = new Map<string, Set<string>>(); // ruleId -> earlier rules that take its packets
  for (const c of rules) decidedFor.set(c.rule.id, new Set());

  for (const protocol of ["tcp", "udp", "icmp"] as const)
    for (const src of srcs)
      for (const dst of dsts)
        for (const port of protocol === "icmp" ? [0] : ports) {
          const pkt = { protocol, src, dst, port };
          const matching = rules.filter((c) => matches(c, pkt));
          if (matching.length === 0) continue;
          const first = matching[0];
          firstWins.add(first.rule.id);
          for (const later of matching.slice(1)) decidedFor.get(later.rule.id)!.add(first.rule.id);

          // Cross-check: our matcher agrees with the real simulator.
          const sim = simulatePacket(policy, {
            protocol,
            src: formatIPv4(src),
            dst: formatIPv4(dst),
            ...(protocol === "icmp" ? {} : { dstPort: port }),
          });
          if (sim.matchedRuleId !== first.rule.id) throw new Error(`oracle/simulator disagree on ${JSON.stringify(pkt)}`);
        }

  const out: string[] = [];
  for (const b of rules) {
    const takers = rules.filter((a) => decidedFor.get(b.rule.id)!.has(a.rule.id));
    if (!firstWins.has(b.rule.id)) {
      const reversed = takers.some((a) => a.rule.action !== b.rule.action);
      out.push(`${reversed ? "SHADOWED" : "REDUNDANT"}:${b.rule.id}`);
    } else {
      for (const a of takers) if (a.rule.action !== b.rule.action) out.push(`CONFLICT:${b.rule.id}<${a.rule.id}`);
    }
  }
  return out.sort();
}
