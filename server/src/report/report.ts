/**
 * FR-6 sanitized report: one policy version, its analysis and recent
 * simulations, as a single self-contained HTML file that prints to PDF.
 *
 * Sanitized means:
 *   - no usernames, user IP addresses, session data or audit-log entries
 *     (the input types below have no field for them, so they cannot leak in);
 *   - every piece of policy text is HTML-escaped, and the file declares a
 *     Content-Security-Policy that blocks scripts and external loads, so a
 *     rule named `<img onerror=...>` is shown as text, never run.
 *
 * Pure function: no HTTP or database access, so it can be tested directly.
 */
import { createHash } from "node:crypto";
import type { AnalysisResult, Finding, Packet, Policy, PortRange, SimulationResult } from "../engine/index.js";

export interface ReportInput {
  policy: Policy;
  version: number;
  /** SHA-256 of the stored version body, so the report can be tied to it. */
  versionSha256: string;
  versionCreatedAt: string;
  /** Version history without authors. */
  versions: { version: number; createdAt: string; comment: string | null; sha256: string }[];
  /** Analysis computed for this report (not taken from history). */
  analysis: AnalysisResult;
  /** Recent stored simulations of this version, newest first, without authors. */
  simulations: { createdAt: string; input: Packet; output: SimulationResult }[];
  /** ISO timestamp. */
  generatedAt: string;
}

export interface ReportOutput {
  filename: string;
  contentType: string;
  body: string;
  sha256: string;
}

/** The most simulations a report lists. */
export const REPORT_MAX_SIMULATIONS = 20;

const SEVERITIES: Finding["severity"][] = ["critical", "high", "medium", "low", "info"];

/** Escapes text for HTML element content and quoted attribute values. */
export function escapeHtml(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}
const e = escapeHtml;

const ports = (p: PortRange | null) => (p === null ? "any" : p.from === p.to ? String(p.from) : `${p.from}-${p.to}`);
const packetText = (p: Packet) => `${p.protocol} ${p.src} → ${p.dst}${p.protocol !== "icmp" && p.dstPort !== undefined ? `:${p.dstPort}` : ""}`;

/** Same verdict wording as the dashboard, from the engine's severity counts. */
function verdict(s: AnalysisResult["summary"]): { label: string; tone: string } {
  if (s.critical + s.high > 0) return { label: "Action needed", tone: "bad" };
  if (s.medium + s.low > 0) return { label: "Review recommended", tone: "warn" };
  return { label: s.info > 0 ? "No issues found (notes only)" : "No issues found", tone: "ok" };
}

function table(head: string[], rows: string[][], empty: string): string {
  if (rows.length === 0) return `<p class="muted">${e(empty)}</p>`;
  const th = head.map((h) => `<th scope="col">${e(h)}</th>`).join("");
  const body = rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("\n");
  return `<table><thead><tr>${th}</tr></thead><tbody>\n${body}\n</tbody></table>`;
}

export function renderReport(input: ReportInput): ReportOutput {
  const { policy, analysis } = input;
  const v = verdict(analysis.summary);
  const t = analysis.thresholds;

  const findingRows = [...analysis.findings]
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity))
    .map((f) => [
      `<span class="sev ${e(f.severity)}">${e(f.severity)}</span>`,
      `<code>${e(f.code)}</code>`,
      f.ruleId === "*" ? "whole policy" : `<code>${e(f.ruleId)}</code>`,
      e((f.relatedRuleIds ?? (f.relatedRuleId ? [f.relatedRuleId] : [])).join(", ") || "—"),
      e(f.message),
      e(f.recommendation),
    ]);

  const ruleRows = policy.rules.map((r, i) => [
    String(i + 1),
    r.enabled ? "yes" : "<strong>no</strong>",
    `<code>${e(r.id)}</code>`,
    e(r.name),
    `<span class="${e(r.action)}">${e(r.action)}</span>`,
    e(r.protocol),
    e(r.src),
    e(r.dst),
    r.protocol === "icmp" ? "n/a" : e(ports(r.dstPorts)),
    e(r.comment ?? ""),
  ]);

  const simRows = input.simulations.slice(0, REPORT_MAX_SIMULATIONS).map((s) => [
    `${e(s.createdAt)} UTC`,
    e(packetText(s.input)),
    `<span class="${e(s.output.decision)}">${e(s.output.decision.toUpperCase())}</span>`,
    s.output.matchedRuleId ? `<code>${e(s.output.matchedRuleId)}</code>` : "default action",
    e(s.output.explanation),
  ]);

  const versionRows = input.versions.map((x) => [
    x.version === input.version ? `<strong>v${x.version}</strong> (this report)` : `v${x.version}`,
    `${e(x.createdAt)} UTC`,
    e(x.comment ?? ""),
    `<code class="hash">${e(x.sha256)}</code>`,
  ]);

  const counts = SEVERITIES.map((s) => `<td>${e(analysis.summary[s])}</td>`).join("");

  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Firewall Forge report: ${e(policy.name)} v${input.version}</title>
<style>
  :root { color-scheme: light; }
  body { font: 14px/1.5 system-ui, sans-serif; color: #1c2330; margin: 2rem auto; max-width: 1100px; padding: 0 1rem; }
  h1 { font-size: 1.5rem; margin: 0 0 .25rem; }
  h2 { font-size: 1.1rem; margin: 2rem 0 .5rem; border-bottom: 2px solid #d9480f; padding-bottom: .2rem; }
  table { width: 100%; border-collapse: collapse; margin: .5rem 0; }
  th, td { text-align: left; padding: .3rem .45rem; border-bottom: 1px solid #dde1e7; vertical-align: top; }
  th { font-size: 12px; color: #4a5568; }
  code { font-family: ui-monospace, Consolas, monospace; font-size: 12.5px; }
  .hash { word-break: break-all; font-size: 11.5px; }
  .muted { color: #5a6474; }
  .meta td:first-child { width: 14rem; color: #4a5568; }
  .sev { padding: 0 .45rem; border-radius: 999px; font-size: 12px; font-weight: 600; color: #fff; background: #5a6474; }
  .sev.critical { background: #862e9c; } .sev.high { background: #c92a2a; } .sev.medium { background: #b35c00; }
  .sev.low { background: #2b8a3e; } .sev.info { background: #1c7ed6; }
  .verdict { display: inline-block; padding: .15rem .7rem; border-radius: 6px; font-weight: 700; color: #fff; }
  .verdict.ok { background: #2b8a3e; } .verdict.warn { background: #b35c00; } .verdict.bad { background: #c92a2a; }
  .allow { color: #2b8a3e; font-weight: 600; } .deny { color: #c92a2a; font-weight: 600; }
  .note { border: 1px solid #dde1e7; border-radius: 6px; padding: .6rem .8rem; background: #f6f7f9; }
  @media print {
    body { margin: 0; max-width: none; font-size: 11px; }
    /* Browsers drop backgrounds when printing by default: use coloured text and a border instead. */
    .sev, .verdict { background: none !important; border: 1.5px solid currentColor; color: #5a6474; }
    .sev.critical { color: #862e9c; } .sev.high, .verdict.bad { color: #c92a2a; } .sev.medium, .verdict.warn { color: #b35c00; }
    .sev.low, .verdict.ok { color: #2b8a3e; } .sev.info { color: #1c7ed6; }
    .screen-only { display: none; }
    tr, .note { break-inside: avoid; }
    h2 { break-after: avoid; }
  }
</style>
</head>
<body>
<header>
  <h1>Firewall policy report</h1>
  <p><strong>${e(policy.name)}</strong> · version ${input.version} · generated ${e(input.generatedAt)}</p>
  <p class="screen-only muted">To save as PDF, use your browser's Print command and choose "Save as PDF".</p>
</header>

<section>
  <h2>1. Summary</h2>
  <p>Analysis status: <span class="verdict ${v.tone}">${e(v.label)}</span></p>
  <table><thead><tr>${SEVERITIES.map((s) => `<th scope="col">${s}</th>`).join("")}</tr></thead><tbody><tr>${counts}</tr></tbody></table>
  <table class="meta"><tbody>
    <tr><td>Policy version</td><td>v${input.version}, saved ${e(input.versionCreatedAt)} UTC</td></tr>
    <tr><td>Version SHA-256</td><td><code class="hash">${e(input.versionSha256)}</code></td></tr>
    <tr><td>Default action</td><td><span class="${e(policy.defaultAction)}">${e(policy.defaultAction)}</span> (applied when no rule matches)</td></tr>
    <tr><td>Rules</td><td>${policy.rules.length} (${policy.rules.filter((r) => !r.enabled).length} disabled)</td></tr>
    <tr><td>Engine version</td><td>${e(analysis.engineVersion)}</td></tr>
    <tr><td>Hint thresholds</td><td>broad network: prefix shorter than /${e(t.broadPrefix)}; wide port range: more than ${e(t.widePortCount)} ports</td></tr>
  </tbody></table>
</section>

<section>
  <h2>2. Findings (shadowing, conflicts, least-privilege hints)</h2>
  <p class="muted">Most severe first. Each finding names the rule, the evidence and a recommended action.</p>
  ${table(["Severity", "Code", "Rule", "Related rules", "Evidence", "Recommended action"], findingRows, "No findings: no unreachable, redundant or conflicting rules, and no least-privilege hints at these thresholds.")}
</section>

<section>
  <h2>3. Rules in evaluation order</h2>
  <p class="muted">The first enabled rule that matches a packet decides; otherwise the default action (${e(policy.defaultAction)}) applies.</p>
  ${table(["#", "Enabled", "ID", "Name", "Action", "Protocol", "Source", "Destination", "Dst ports", "Comment"], ruleRows, "This policy has no rules.")}
</section>

<section>
  <h2>4. Recent packet simulations of v${input.version}</h2>
  <p class="muted">Up to ${REPORT_MAX_SIMULATIONS} most recent stored simulations, newest first.</p>
  ${table(["When", "Packet", "Decision", "Decided by", "Explanation"], simRows, "No simulations have been run on this version.")}
</section>

<section>
  <h2>5. Version history</h2>
  ${table(["Version", "Saved", "Comment", "SHA-256"], versionRows, "No versions.")}
</section>

<section>
  <h2>6. Reproducing this report</h2>
  <div class="note">
    <p>The findings above were computed when this report was generated, from version ${input.version} (SHA-256 above), with engine ${e(analysis.engineVersion)} and the thresholds listed in the summary. Running the analysis again on that version with the same engine and thresholds gives the same findings.</p>
    <p>The SHA-256 of this file was sent with the download (header <code>X-Content-SHA256</code>) and recorded in the audit log entry for this export (<code>policy.report</code>).</p>
  </div>
</section>

<footer>
  <h2>About this report</h2>
  <p class="muted">Sanitized: this report leaves out usernames, user IP addresses, session data and audit-log entries. Version comments and rule text are included as written, shown as plain text. The file loads nothing from the network and runs no scripts.</p>
  <p class="muted">Findings are advice for a person to review, within the limits of the Firewall Forge model (IPv4 only, stateless, one ordered rule list, first match wins). Test any change before applying it to a real device.</p>
</footer>
</body>
</html>
`;

  const safeName = policy.name.replace(/[^A-Za-z0-9_-]+/g, "_").slice(0, 40) || "policy";
  return {
    filename: `${safeName}_v${input.version}_report.html`,
    contentType: "text/html; charset=utf-8",
    body: html,
    sha256: createHash("sha256").update(html).digest("hex"),
  };
}
