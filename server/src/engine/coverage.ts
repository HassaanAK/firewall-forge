/**
 * Union coverage: does a set of earlier rules, taken together, match every
 * packet a later rule could match?
 *
 * A rule's traffic is modelled as boxes in (protocol × src × dst × port) space,
 * one box per concrete protocol. This mirrors simulatePacket exactly:
 *   - protocol "any" expands to tcp, udp and icmp;
 *   - icmp packets have no port, so an icmp box always spans every port, even
 *     when the rule ("any" + dstPorts) restricts ports for tcp/udp.
 *
 * Coverage is decided by subtracting each earlier rule's boxes from the later
 * rule's boxes. If nothing is left, the later rule can never be the first match.
 */
import type { CompiledRule } from "./compiled.js";

type ConcreteProtocol = "tcp" | "udp" | "icmp";

interface Interval {
  lo: number; // inclusive
  hi: number; // inclusive
}

export interface Box {
  protocol: ConcreteProtocol;
  src: Interval;
  dst: Interval;
  port: Interval;
}

const ALL_PORTS: Interval = { lo: 1, hi: 65535 };

/**
 * Work budget for one target rule, counted in piece-versus-box comparisons.
 * Real policies use a tiny fraction of it; the cap exists so a hostile policy
 * (up to the 500-rule validation limit) cannot tie up the CPU or memory.
 */
export const MAX_COVERAGE_WORK = 200_000;

export function ruleBoxes(c: CompiledRule): Box[] {
  const protocols: ConcreteProtocol[] = c.rule.protocol === "any" ? ["tcp", "udp", "icmp"] : [c.rule.protocol];
  const src = { lo: c.src.start, hi: c.src.end };
  const dst = { lo: c.dst.start, hi: c.dst.end };
  return protocols.map((protocol) => ({
    protocol,
    src,
    dst,
    port: protocol === "icmp" ? ALL_PORTS : { lo: c.ports.from, hi: c.ports.to },
  }));
}

function intervalsOverlap(a: Interval, b: Interval): boolean {
  return a.lo <= b.hi && b.lo <= a.hi;
}

export function boxesOverlap(a: Box, b: Box): boolean {
  return (
    a.protocol === b.protocol &&
    intervalsOverlap(a.src, b.src) &&
    intervalsOverlap(a.dst, b.dst) &&
    intervalsOverlap(a.port, b.port)
  );
}

/** The parts of `a` that are not inside `b`, as disjoint boxes. */
export function subtractBox(a: Box, b: Box): Box[] {
  if (!boxesOverlap(a, b)) return [a];

  const pieces: Box[] = [];
  let rest = a;
  // Peel off the slabs of `rest` that lie outside `b`, one dimension at a time.
  for (const dim of ["src", "dst", "port"] as const) {
    const r = rest[dim];
    const cut = b[dim];
    if (r.lo < cut.lo) pieces.push({ ...rest, [dim]: { lo: r.lo, hi: cut.lo - 1 } });
    if (r.hi > cut.hi) pieces.push({ ...rest, [dim]: { lo: cut.hi + 1, hi: r.hi } });
    rest = { ...rest, [dim]: { lo: Math.max(r.lo, cut.lo), hi: Math.min(r.hi, cut.hi) } };
  }
  // What remains in `rest` is inside `b` and is dropped.
  return pieces;
}

export type UnionCoverage =
  | { status: "covered"; contributors: CompiledRule[] }
  | { status: "not-covered" }
  | { status: "too-complex" };

/**
 * Checks whether `earlier` rules (in policy order) together cover `target`.
 * `contributors` lists, in order, every earlier rule that is the first match
 * for some part of the target's traffic: that is the evidence for the finding.
 */
export function unionCoverage(
  target: CompiledRule,
  earlier: CompiledRule[],
  maxWork = MAX_COVERAGE_WORK,
): UnionCoverage {
  const targetBoxes = ruleBoxes(target);
  let remaining = targetBoxes;
  const contributors: CompiledRule[] = [];
  let work = 0;

  for (const rule of earlier) {
    const cutters = ruleBoxes(rule);
    // Cheap pre-filter: a rule that misses the whole target cannot touch any piece of it.
    if (!targetBoxes.some((t) => cutters.some((cut) => boxesOverlap(t, cut)))) continue;

    work += remaining.length * cutters.length;
    if (work > maxWork) return { status: "too-complex" };
    if (!remaining.some((piece) => cutters.some((cut) => boxesOverlap(piece, cut)))) continue;

    contributors.push(rule);
    for (const cut of cutters) {
      work += remaining.length;
      if (work > maxWork) return { status: "too-complex" };
      remaining = remaining.flatMap((piece) => subtractBox(piece, cut));
    }
    if (remaining.length === 0) return { status: "covered", contributors };
  }

  return { status: "not-covered" };
}
