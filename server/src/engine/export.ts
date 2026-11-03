/**
 * FR-6 Policy export. Vendor-neutral JSON plus an illustrative iptables-style
 * text rendering. Every export carries a SHA-256 so it can be verified later.
 */
import { createHash } from "node:crypto";
import { ENGINE_VERSION, type Policy } from "./types.js";

export type ExportFormat = "json" | "iptables";

export interface ExportResult {
  format: ExportFormat;
  filename: string;
  contentType: string;
  body: string;
  sha256: string;
}

export function exportPolicy(policy: Policy, format: ExportFormat, meta: { version: number }): ExportResult {
  const body = format === "json" ? toJson(policy, meta.version) : toIptables(policy, meta.version);
  const safeName = policy.name.replace(/[^A-Za-z0-9_-]+/g, "_").slice(0, 40) || "policy";
  return {
    format,
    filename: `${safeName}_v${meta.version}.${format === "json" ? "json" : "rules"}`,
    contentType: format === "json" ? "application/json" : "text/plain",
    body,
    sha256: createHash("sha256").update(body).digest("hex"),
  };
}

function toJson(policy: Policy, version: number): string {
  return JSON.stringify({ format: "firewall-forge/v1", engineVersion: ENGINE_VERSION, version, policy }, null, 2);
}

function toIptables(policy: Policy, version: number): string {
  const lines = [
    `# Firewall Forge export — "${policy.name}" v${version} (engine ${ENGINE_VERSION})`,
    `# Illustrative rendering; review before applying to any real device.`,
    `*filter`,
    `:FORWARD ${policy.defaultAction === "deny" ? "DROP" : "ACCEPT"} [0:0]`,
  ];
  for (const r of policy.rules) {
    if (!r.enabled) {
      lines.push(`# (disabled) ${r.id} ${r.name}`);
      continue;
    }
    const parts = ["-A FORWARD"];
    if (r.protocol !== "any") parts.push(`-p ${r.protocol}`);
    if (r.src !== "any") parts.push(`-s ${r.src}`);
    if (r.dst !== "any") parts.push(`-d ${r.dst}`);
    if (r.dstPorts) parts.push(`--dport ${r.dstPorts.from === r.dstPorts.to ? r.dstPorts.from : `${r.dstPorts.from}:${r.dstPorts.to}`}`);
    parts.push(`-m comment --comment "${r.id}"`);
    parts.push(`-j ${r.action === "allow" ? "ACCEPT" : "DROP"}`);
    lines.push(parts.join(" "));
  }
  lines.push("COMMIT", "");
  return lines.join("\n");
}
