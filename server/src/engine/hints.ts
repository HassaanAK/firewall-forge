/**
 * FR-3 Least-privilege hints. Thresholds live in one place so they can be
 * stored with results and changed by an administrator later.
 */
import { compileRules } from "./compiled.js";
import type { Finding, Policy, Protocol } from "./types.js";

export const DEFAULT_HINT_THRESHOLDS = {
  /** Allow rules with a prefix shorter than this are "broad". */
  broadPrefix: 16,
  /** Allow rules exposing more ports than this are "wide". */
  widePortCount: 100,
};
export type HintThresholds = typeof DEFAULT_HINT_THRESHOLDS;

const SENSITIVE_PORTS: { port: number; service: string; protocols: Protocol[] }[] = [
  { port: 22, service: "SSH", protocols: ["tcp"] },
  { port: 23, service: "Telnet", protocols: ["tcp"] },
  { port: 445, service: "SMB", protocols: ["tcp"] },
  { port: 3306, service: "MySQL", protocols: ["tcp"] },
  { port: 3389, service: "RDP", protocols: ["tcp", "udp"] },
  { port: 5432, service: "PostgreSQL", protocols: ["tcp"] },
];

export function leastPrivilegeHints(policy: Policy, t: HintThresholds = DEFAULT_HINT_THRESHOLDS): Finding[] {
  const findings: Finding[] = [];

  if (policy.defaultAction === "allow") {
    findings.push({
      code: "DEFAULT_ALLOW",
      severity: "high",
      ruleId: "*",
      message: "The policy allows any traffic that no rule matches.",
      recommendation: 'Set defaultAction to "deny" and allow only what is needed.',
    });
  }

  for (const c of compileRules(policy.rules)) {
    if (c.rule.action !== "allow") continue;
    const n = `Rule #${c.index + 1} "${c.rule.name}"`;
    const anySrc = c.src.prefix === 0;
    const anyDst = c.dst.prefix === 0;
    // Compiled ports turn "any" into 1-65535, so an explicit full range counts too.
    const anyPort = c.rule.protocol !== "icmp" && c.ports.from === 1 && c.ports.to === 65535;
    const broadSrc = anySrc || c.src.prefix < t.broadPrefix;

    if (anySrc && anyDst && anyPort) {
      const traffic = c.rule.protocol === "any" ? "all traffic" : `all ${c.rule.protocol.toUpperCase()} traffic`;
      findings.push({
        code: "ALLOW_ALL",
        severity: "critical",
        ruleId: c.rule.id,
        message: `${n} allows ${traffic} (any source, any destination, any port).`,
        recommendation: "Replace with specific source, destination and port rules.",
      });
      continue; // the other hints would just repeat this
    }

    if (c.src.prefix < t.broadPrefix || c.dst.prefix < t.broadPrefix) {
      findings.push({
        code: "BROAD_NETWORK",
        severity: "medium",
        ruleId: c.rule.id,
        message: `${n} allows a network wider than /${t.broadPrefix} (src ${c.rule.src}, dst ${c.rule.dst}).`,
        recommendation: "Narrow the source/destination to the hosts that actually need access.",
      });
    }

    const portCount = c.ports.to - c.ports.from + 1;
    if (c.rule.protocol !== "icmp" && portCount > t.widePortCount) {
      findings.push({
        code: "WIDE_PORT_RANGE",
        severity: "medium",
        ruleId: c.rule.id,
        message: `${n} opens ${portCount} ports (${c.ports.from}-${c.ports.to}).`,
        recommendation: "List only the service ports in use.",
      });
    }

    // Broad sources count as well as "any", so splitting 0.0.0.0/0 into smaller ranges can't hide an exposure.
    if (broadSrc) {
      for (const { port, service, protocols } of SENSITIVE_PORTS) {
        const protocolMatches = c.rule.protocol === "any" || protocols.includes(c.rule.protocol);
        if (protocolMatches && port >= c.ports.from && port <= c.ports.to) {
          findings.push({
            code: "SENSITIVE_PORT_EXPOSED",
            severity: anySrc ? "high" : "medium",
            ruleId: c.rule.id,
            message: `${n} exposes ${service} (port ${port}) to ${anySrc ? "any source" : `the wide source range ${c.rule.src}`}.`,
            recommendation: `Restrict ${service} to an admin network or VPN range.`,
          });
        }
      }
    }
  }

  return findings;
}
