/**
 * Stored results (history) and the dashboard's views of them: status, filters
 * and side-by-side comparison. Everything here only reads engine output that
 * the server stored with its engine version and thresholds; no decision is
 * made in the browser.
 */
import type { Finding } from "./api";

export type Severity = Finding["severity"];
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface Thresholds {
  broadPrefix: number;
  widePortCount: number;
}

export interface AnalysisOutput {
  findings: Finding[];
  summary: Record<Severity, number>;
  engineVersion: string;
  thresholds?: Thresholds;
}

export interface Packet {
  protocol: "tcp" | "udp" | "icmp";
  src: string;
  dst: string;
  dstPort?: number;
}

export interface TraceStep {
  ruleId: string;
  index: number;
  matched: boolean;
  reason: string;
}

export interface SimulationOutput {
  decision: "allow" | "deny";
  matchedRuleId: string | null;
  matchedRuleIndex: number | null;
  explanation: string;
  trace: TraceStep[];
  engineVersion: string;
}

interface ResultBase {
  id: string;
  version: number;
  engineVersion: string;
  createdAt: string;
  createdBy: string;
}
export type StoredResult =
  | (ResultBase & { kind: "analysis"; input: null; output: AnalysisOutput })
  | (ResultBase & { kind: "simulation"; input: Packet; output: SimulationOutput });

/** SQLite stores UTC as "YYYY-MM-DD HH:MM:SS". */
export const formatTime = (s: string) => `${s} UTC`;

export const formatPacket = (p: Packet) => `${p.protocol} ${p.src} → ${p.dst}${p.protocol !== "icmp" && p.dstPort !== undefined ? `:${p.dstPort}` : ""}`;

export function formatThresholds(t: Thresholds | undefined): string {
  return t ? `broad network < /${t.broadPrefix}, wide port range > ${t.widePortCount} ports` : "not recorded";
}

// ---------- status ----------

export type Tone = "ok" | "warn" | "bad";

/** One-line verdict for an analysis, derived only from the engine's severity counts. */
export function analysisStatus(summary: Record<Severity, number>): { label: string; tone: Tone } {
  if ((summary.critical ?? 0) + (summary.high ?? 0) > 0) return { label: "Action needed", tone: "bad" };
  if ((summary.medium ?? 0) + (summary.low ?? 0) > 0) return { label: "Review recommended", tone: "warn" };
  if ((summary.info ?? 0) > 0) return { label: "No issues found (notes only)", tone: "ok" };
  return { label: "No issues found", tone: "ok" };
}

export function summarizeCounts(summary: Record<Severity, number>): string {
  const parts = SEVERITIES.filter((s) => (summary[s] ?? 0) > 0).map((s) => `${summary[s]} ${s}`);
  return parts.length ? parts.join(" · ") : "no findings";
}

export function summarizeResult(r: StoredResult): string {
  if (r.kind === "analysis") return summarizeCounts(r.output.summary);
  const o = r.output;
  return `${formatPacket(r.input)} = ${o.decision.toUpperCase()} (${o.matchedRuleId ?? "default action"})`;
}

// ---------- filters ----------

export interface FindingFilter {
  /** Empty = all severities. */
  severities: Severity[];
  /** "" = all codes. */
  code: string;
  /** Matches rule ids, message and recommendation, case-insensitive. */
  text: string;
}
export const NO_FINDING_FILTER: FindingFilter = { severities: [], code: "", text: "" };

export const relatedIds = (f: Finding): string[] => f.relatedRuleIds ?? (f.relatedRuleId ? [f.relatedRuleId] : []);

export function filterFindings(findings: Finding[], f: FindingFilter): Finding[] {
  const q = f.text.trim().toLowerCase();
  return findings.filter(
    (x) =>
      (f.severities.length === 0 || f.severities.includes(x.severity)) &&
      (f.code === "" || x.code === f.code) &&
      (q === "" || [x.ruleId, ...relatedIds(x), x.message, x.recommendation].some((s) => s.toLowerCase().includes(q))),
  );
}

/** Most severe first, then policy order is kept (sort is stable). */
export const sortBySeverity = (findings: Finding[]) => [...findings].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));

export interface HistoryFilter {
  kind: "" | StoredResult["kind"];
  /** 0 = all versions. */
  version: number;
}

export const filterHistory = (results: StoredResult[], f: HistoryFilter) =>
  results.filter((r) => (f.kind === "" || r.kind === f.kind) && (f.version === 0 || r.version === f.version));

// ---------- comparison ----------

/**
 * Identifies "the same finding" across two analyses. Messages and
 * recommendations quote rule positions (#3), which change when rules move, so
 * positions are blanked out; rule ids, code and severity are kept.
 */
export function findingKey(f: Finding): string {
  return [f.code, f.severity, f.ruleId, relatedIds(f).join(","), f.recommendation.replace(/#\d+/g, "#")].join("|");
}

export interface AnalysisComparison {
  added: Finding[];
  resolved: Finding[];
  unchanged: Finding[];
  settings: { label: string; a: string; b: string; changed: boolean }[];
}

/** What changed from analysis `a` (older) to analysis `b` (newer). */
export function compareAnalyses(
  a: { version: number; output: AnalysisOutput },
  b: { version: number; output: AnalysisOutput },
): AnalysisComparison {
  // Multiset difference, so duplicate keys are matched one for one.
  const pool = new Map<string, Finding[]>();
  for (const f of a.output.findings) {
    const k = findingKey(f);
    pool.set(k, [...(pool.get(k) ?? []), f]);
  }
  const added: Finding[] = [];
  const unchanged: Finding[] = [];
  for (const f of b.output.findings) {
    const left = pool.get(findingKey(f));
    if (left && left.length) {
      left.shift();
      unchanged.push(f);
    } else added.push(f);
  }
  const resolved = [...pool.values()].flat();

  const row = (label: string, x: string, y: string) => ({ label, a: x, b: y, changed: x !== y });
  const ta = a.output.thresholds;
  const tb = b.output.thresholds;
  return {
    added,
    resolved,
    unchanged,
    settings: [
      row("Policy version", `v${a.version}`, `v${b.version}`),
      row("Engine version", a.output.engineVersion, b.output.engineVersion),
      row("Broad network threshold", ta ? `/${ta.broadPrefix}` : "—", tb ? `/${tb.broadPrefix}` : "—"),
      row("Wide port range threshold", ta ? `${ta.widePortCount} ports` : "—", tb ? `${tb.widePortCount} ports` : "—"),
      ...SEVERITIES.map((s) => row(`${s[0].toUpperCase()}${s.slice(1)} findings`, String(a.output.summary[s] ?? 0), String(b.output.summary[s] ?? 0))),
    ],
  };
}

export interface SimulationComparison {
  samePacket: boolean;
  rows: { label: string; a: string; b: string; changed: boolean }[];
}

export function compareSimulations(
  a: { version: number; input: Packet; output: SimulationOutput },
  b: { version: number; input: Packet; output: SimulationOutput },
): SimulationComparison {
  const row = (label: string, x: string, y: string) => ({ label, a: x, b: y, changed: x !== y });
  const pa = formatPacket(a.input);
  const pb = formatPacket(b.input);
  return {
    samePacket: pa === pb,
    rows: [
      row("Packet", pa, pb),
      row("Policy version", `v${a.version}`, `v${b.version}`),
      row("Decision", a.output.decision.toUpperCase(), b.output.decision.toUpperCase()),
      row("Decided by", a.output.matchedRuleId ?? "default action", b.output.matchedRuleId ?? "default action"),
      row("Rules checked", String(a.output.trace.length), String(b.output.trace.length)),
      row("Engine version", a.output.engineVersion, b.output.engineVersion),
    ],
  };
}

/** Puts two results in time order (older first); history is listed newest first. */
export function chronological<T extends { createdAt: string }>(x: T, y: T, listIndex: (r: T) => number): [T, T] {
  if (x.createdAt !== y.createdAt) return x.createdAt < y.createdAt ? [x, y] : [y, x];
  return listIndex(x) > listIndex(y) ? [x, y] : [y, x];
}
