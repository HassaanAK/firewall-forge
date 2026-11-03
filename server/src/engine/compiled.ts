/** Pre-parsed rule representation shared by the simulator and the analyzers. */
import { parseCidr, rangeIsSubset, rangesOverlap, type IpRange } from "./ip.js";
import type { PortRange, Protocol, Rule } from "./types.js";

export interface CompiledRule {
  rule: Rule;
  index: number; // position in the policy (0-based)
  src: IpRange;
  dst: IpRange;
  ports: PortRange; // "any" becomes 1-65535; icmp also uses the full range
}

const ALL_PORTS: PortRange = { from: 1, to: 65535 };

export function compileRules(rules: Rule[]): CompiledRule[] {
  return rules
    .map((rule, index) => ({ rule, index }))
    .filter(({ rule }) => rule.enabled)
    .map(({ rule, index }) => ({
      rule,
      index,
      src: parseCidr(rule.src),
      dst: parseCidr(rule.dst),
      ports: rule.protocol === "icmp" || rule.dstPorts === null ? ALL_PORTS : rule.dstPorts,
    }));
}

export function protocolCovers(outer: Protocol, inner: Protocol): boolean {
  return outer === "any" || outer === inner;
}

export function protocolsOverlap(a: Protocol, b: Protocol): boolean {
  return a === "any" || b === "any" || a === b;
}

function portsSubset(inner: PortRange, outer: PortRange): boolean {
  return inner.from >= outer.from && inner.to <= outer.to;
}

function portsOverlap(a: PortRange, b: PortRange): boolean {
  return a.from <= b.to && b.from <= a.to;
}

/** Every packet matched by `inner` is also matched by `outer`. */
export function ruleCovers(outer: CompiledRule, inner: CompiledRule): boolean {
  return (
    protocolCovers(outer.rule.protocol, inner.rule.protocol) &&
    rangeIsSubset(inner.src, outer.src) &&
    rangeIsSubset(inner.dst, outer.dst) &&
    portsSubset(inner.ports, outer.ports)
  );
}

/** At least one packet is matched by both rules. */
export function rulesOverlap(a: CompiledRule, b: CompiledRule): boolean {
  return (
    protocolsOverlap(a.rule.protocol, b.rule.protocol) &&
    rangesOverlap(a.src, b.src) &&
    rangesOverlap(a.dst, b.dst) &&
    portsOverlap(a.ports, b.ports)
  );
}
