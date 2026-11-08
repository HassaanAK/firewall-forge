/**
 * Sanitized analysis report. Turns an analysis result into a human-readable
 * artifact — structured JSON for the UI, or a self-contained HTML page to save
 * or print — with a SHA-256 so a stored report can be verified later.
 *
 * Security: every piece of user-controlled text (policy name, rule names,
 * finding messages) is HTML-escaped. A report can never carry markup or script
 * into whoever opens it, even if a rule was named "<script>…".
 */
import { createHash } from "node:crypto";
import type { HintThresholds } from "./hints.js";
import type { Action, Finding, Policy, Severity } from "./types.js";

/** A finding flattened for display: related rules collapsed, rule name resolved. */
export interface ReportFinding {
  code: string;
  severity: Severity;
  ruleId: string;
  /** The rule's name, or "(policy default)" for policy-wide findings (ruleId "*"). */
  ruleName: string;
  relatedRuleIds: string[];
  message: string;
  recommendation: string;
}

export interface PolicyReport {
  schema: "firewall-forge-report/v1";
  engineVersion: string;
  generatedAt: string;
  policy: {
    policyId?: string;
    name: string;
    version: number;
    defaultAction: Action;
    ruleCount: number;
    enabledCount: number;
    disabledCount: number;
  };
  summary: Record<Severity, number>;
  totalFindings: number;
  thresholds: HintThresholds;
  findings: ReportFinding[];
}

/** Structural shape of an AnalysisResult — avoids importing from index.ts (cycle). */
interface AnalysisLike {
  findings: Finding[];
  summary: Record<Severity, number>;
  engineVersion: string;
  thresholds: HintThresholds;
}

interface ReportMeta {
  version: number;
  /** ISO timestamp, injected by the caller so this function stays pure and testable. */
  generatedAt: string;
  policyId?: string;
}

export interface ReportFile {
  format: "html" | "json";
  filename: string;
  contentType: string;
  body: string;
  sha256: string;
}

const SEVERITY_RANK: Record<Severity, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

/** Builds the structured report from a policy and its analysis. Pure. */
export function buildReport(policy: Policy, analysis: AnalysisLike, meta: ReportMeta): PolicyReport {
  const nameById = new Map(policy.rules.map((r) => [r.id, r.name] as const));

  const findings: ReportFinding[] = analysis.findings
    .map((f) => ({
      code: f.code,
      severity: f.severity,
      ruleId: f.ruleId,
      ruleName: f.ruleId === "*" ? "(policy default)" : nameById.get(f.ruleId) ?? f.ruleId,
      relatedRuleIds: f.relatedRuleIds ?? (f.relatedRuleId ? [f.relatedRuleId] : []),
      message: f.message,
      recommendation: f.recommendation,
    }))
    // Most serious first. Array sort is stable, so same-severity findings keep engine order.
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);

  const enabledCount = policy.rules.filter((r) => r.enabled).length;

  return {
    schema: "firewall-forge-report/v1",
    engineVersion: analysis.engineVersion,
    generatedAt: meta.generatedAt,
    policy: {
      policyId: meta.policyId,
      name: policy.name,
      version: meta.version,
      defaultAction: policy.defaultAction,
      ruleCount: policy.rules.length,
      enabledCount,
      disabledCount: policy.rules.length - enabledCount,
    },
    summary: analysis.summary,
    totalFindings: analysis.findings.length,
    thresholds: analysis.thresholds,
    findings,
  };
}

/** Renders a report to a downloadable file (html or json) with a content hash. */
export function renderReport(report: PolicyReport, format: "html" | "json"): ReportFile {
  const safeName = report.policy.name.replace(/[^A-Za-z0-9_-]+/g, "_").slice(0, 40) || "policy";
  const body = format === "json" ? toJson(report) : toHtml(report);
  return {
    format,
    filename: `${safeName}_v${report.policy.version}_report.${format}`,
    contentType: format === "json" ? "application/json; charset=utf-8" : "text/html; charset=utf-8",
    body,
    sha256: createHash("sha256").update(body).digest("hex"),
  };
}

const ESCAPE: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
/** Escapes the five HTML-significant characters. Applied to every untrusted string. */
function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ESCAPE[c]);
}

function toJson(report: PolicyReport): string {
  return JSON.stringify(report, null, 2);
}

function toHtml(report: PolicyReport): string {
  const p = report.policy;
  const s = report.summary;

  const rows =
    report.findings.length === 0
      ? `<tr><td colspan="4" class="none">No shadowing, conflicts or least-privilege hints were detected.</td></tr>`
      : report.findings
          .map(
            (f) => `        <tr class="sev-${esc(f.severity)}">
          <td><span class="pill">${esc(f.severity)}</span></td>
          <td><code>${esc(f.code)}</code></td>
          <td>${esc(f.ruleName)} <span class="id">${esc(f.ruleId)}</span>${
            f.relatedRuleIds.length ? ` <span class="id">↔ ${esc(f.relatedRuleIds.join(", "))}</span>` : ""
          }</td>
          <td>${esc(f.message)}<br><em>${esc(f.recommendation)}</em></td>
        </tr>`,
          )
          .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Firewall Forge report — ${esc(p.name)} v${p.version}</title>
<style>
  :root { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; color: #1b1f24; }
  body { max-width: 900px; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }
  h1 { color: #1E3A5F; margin-bottom: .25rem; }
  .notice { background: #fff6ec; border: 1px solid #f0c38a; border-radius: 6px; padding: .6rem .8rem; color: #6b4a1b; }
  dl.meta { display: grid; grid-template-columns: max-content 1fr; gap: .2rem .8rem; }
  dl.meta div { display: contents; }
  dl.meta dt { font-weight: 600; color: #555; }
  ul.summary { list-style: none; padding: 0; display: flex; flex-wrap: wrap; gap: .5rem; }
  ul.summary li { background: #eef1f5; border-radius: 4px; padding: .2rem .6rem; }
  table { border-collapse: collapse; width: 100%; }
  th, td { text-align: left; vertical-align: top; padding: .5rem; border-bottom: 1px solid #e3e7ec; }
  th { background: #1E3A5F; color: #fff; }
  code { background: #eef1f5; padding: 0 .3rem; border-radius: 3px; }
  .id { color: #888; font-size: .85em; }
  .pill { display: inline-block; border-radius: 10px; padding: 0 .5rem; color: #fff; font-size: .8em; text-transform: uppercase; }
  .sev-critical .pill { background: #8b1a1a; } .sev-high .pill { background: #D65932; }
  .sev-medium .pill { background: #b8860b; } .sev-low .pill { background: #4a6fa5; }
  .sev-info .pill { background: #6b7280; }
  .none { color: #2e7d32; }
  footer { margin-top: 2rem; color: #888; font-size: .85em; }
</style>
</head>
<body>
  <h1>Firewall Forge analysis report</h1>
  <p class="notice">Illustrative report generated by the security engine — <strong>review it before acting on it</strong>. It does not replace a device-specific security review.</p>
  <dl class="meta">
    <div><dt>Policy</dt><dd>${esc(p.name)}</dd></div>
    <div><dt>Version</dt><dd>${p.version}</dd></div>
    <div><dt>Default action</dt><dd>${esc(p.defaultAction)}</dd></div>
    <div><dt>Rules</dt><dd>${p.ruleCount} (${p.enabledCount} enabled, ${p.disabledCount} disabled)</dd></div>
    <div><dt>Engine</dt><dd>${esc(report.engineVersion)}</dd></div>
    <div><dt>Generated</dt><dd>${esc(report.generatedAt)}</dd></div>
  </dl>
  <h2>Summary</h2>
  <ul class="summary">
    <li>critical: ${s.critical}</li>
    <li>high: ${s.high}</li>
    <li>medium: ${s.medium}</li>
    <li>low: ${s.low}</li>
    <li>info: ${s.info}</li>
  </ul>
  <p>${report.totalFindings} finding${report.totalFindings === 1 ? "" : "s"}.</p>
  <h2>Findings</h2>
  <table>
    <thead><tr><th>Severity</th><th>Code</th><th>Rule</th><th>Detail &amp; recommendation</th></tr></thead>
    <tbody>
${rows}
    </tbody>
  </table>
  <footer>Firewall Forge · engine ${esc(report.engineVersion)} · report schema ${esc(report.schema)}</footer>
</body>
</html>`;
}
