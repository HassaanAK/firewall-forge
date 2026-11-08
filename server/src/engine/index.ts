/**
 * Security engine public API. Pure functions only — no HTTP, no database.
 * The API layer calls these; tests call them directly.
 */
import { leastPrivilegeHints, DEFAULT_HINT_THRESHOLDS, type HintThresholds } from "./hints.js";
import { detectShadowing } from "./shadow.js";
import { ENGINE_VERSION, type Finding, type Policy } from "./types.js";

export * from "./types.js";
export * from "./validate.js";
export * from "./simulate.js";
export * from "./shadow.js";
export * from "./hints.js";
export * from "./diff.js";
export * from "./export.js";
export * from "./report.js";

export interface AnalysisResult {
  findings: Finding[];
  summary: Record<Finding["severity"], number>;
  engineVersion: string;
  thresholds: HintThresholds;
}

/** Runs FR-2 and FR-3 together and returns reproducible evidence. */
export function analyzePolicy(policy: Policy, thresholds: HintThresholds = DEFAULT_HINT_THRESHOLDS): AnalysisResult {
  const findings = [...detectShadowing(policy), ...leastPrivilegeHints(policy, thresholds)];
  const summary = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
  for (const f of findings) summary[f.severity]++;
  return { findings, summary, engineVersion: ENGINE_VERSION, thresholds };
}
