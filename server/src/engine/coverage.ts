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
 * Work budgets, counted in piece-versus-box comparisons. Real policies use a
 * tiny fraction of them; they exist so a hostile policy (up to the 500-rule
 * validation limit) cannot tie up the CPU or memory.
 *   MAX_COVERAGE_WORK: one check (one rule's union check, or one rule pair).
 *   MAX_POLICY_WORK:   all checks for one policy together.
 */
export const MAX_COVERAGE_WORK = 200_000;
export const MAX_POLICY_WORK = 2_000_000;

/** Mutable work counter; pass the same object to share one budget across calls. */
export interface WorkBudget {
  left: number;
}

/** Runs `fn` with at most `cap` work taken from `policy`, and charges what it used. */
export function withBudget<T>(policy: WorkBudget, cap: number, fn: (budget: WorkBudget) => T): T {
  const local = { left: Math.min(cap, policy.left) };
  const granted = local.left;
  const result = fn(local);
  policy.left -= granted - local.left;
  return result;
}

const boxCache = new WeakMap<CompiledRule, Box[]>();

export function ruleBoxes(c: CompiledRule): Box[] {
  const cached = boxCache.get(c);
  if (cached) return cached;
  const protocols: ConcreteProtocol[] = c.rule.protocol === "any" ? ["tcp", "udp", "icmp"] : [c.rule.protocol];
  const src = { lo: c.src.start, hi: c.src.end };
  const dst = { lo: c.dst.start, hi: c.dst.end };
  const boxes = protocols.map((protocol) => ({
    protocol,
    src,
    dst,
    port: protocol === "icmp" ? ALL_PORTS : { lo: c.ports.from, hi: c.ports.to },
  }));
  boxCache.set(c, boxes);
  return boxes;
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

/** The part of `a` that is also inside `b`, or null when they do not overlap. */
export function intersectBox(a: Box, b: Box): Box | null {
  if (!boxesOverlap(a, b)) return null;
  const clip = (x: Interval, y: Interval) => ({ lo: Math.max(x.lo, y.lo), hi: Math.min(x.hi, y.hi) });
  return { protocol: a.protocol, src: clip(a.src, b.src), dst: clip(a.dst, b.dst), port: clip(a.port, b.port) };
}

type Subtraction =
  | { status: "done"; remaining: Box[]; contributors: CompiledRule[] }
  | { status: "too-complex" };

/**
 * Removes, in policy order, the traffic of each rule in `rules` from `start`.
 * `contributors` are the rules that removed something, i.e. the first match
 * for part of `start`. Stops early once nothing is left.
 */
function subtractRules(start: Box[], rules: CompiledRule[], budget: WorkBudget): Subtraction {
  let remaining = start;
  const contributors: CompiledRule[] = [];

  for (const rule of rules) {
    if (remaining.length === 0) break;
    if (--budget.left < 0) return { status: "too-complex" };
    const cutters = ruleBoxes(rule);
    // Cheap pre-filter: a rule that misses the whole starting set cannot touch any piece of it.
    if (!start.some((t) => cutters.some((cut) => boxesOverlap(t, cut)))) continue;

    budget.left -= remaining.length * cutters.length;
    if (budget.left < 0) return { status: "too-complex" };
    if (!remaining.some((piece) => cutters.some((cut) => boxesOverlap(piece, cut)))) continue;

    contributors.push(rule);
    for (const cut of cutters) {
      budget.left -= remaining.length;
      if (budget.left < 0) return { status: "too-complex" };
      remaining = remaining.flatMap((piece) => subtractBox(piece, cut));
    }
  }
  return { status: "done", remaining, contributors };
}

/**
 * Checks whether `earlier` rules (in policy order) together cover `target`.
 * `contributors` lists, in order, every earlier rule that is the first match
 * for some part of the target's traffic: that is the evidence for the finding.
 */
export function unionCoverage(
  target: CompiledRule,
  earlier: CompiledRule[],
  budget: WorkBudget = { left: MAX_COVERAGE_WORK },
): UnionCoverage {
  const result = subtractRules(ruleBoxes(target), earlier, budget);
  if (result.status === "too-complex") return result;
  return result.remaining.length === 0
    ? { status: "covered", contributors: result.contributors }
    : { status: "not-covered" };
}

/**
 * Is `a` the first match for at least one packet that `b` also matches?
 * `beforeA` are the rules above `a`; whatever they match is not decided by `a`.
 * Returns "too-complex" when the work budget runs out.
 */
export function winsSharedTraffic(
  a: CompiledRule,
  b: CompiledRule,
  beforeA: CompiledRule[],
  budget: WorkBudget = { left: MAX_COVERAGE_WORK },
): boolean | "too-complex" {
  const shared = ruleBoxes(a).flatMap((x) => ruleBoxes(b).map((y) => intersectBox(x, y)).filter((z): z is Box => z !== null));
  if (shared.length === 0) return false;
  const result = subtractRules(shared, beforeA, budget);
  return result.status === "too-complex" ? result.status : result.remaining.length > 0;
}
