/**
 * Core data model for the security engine.
 * Everything here is plain data so engine functions stay pure and testable.
 */

export const ENGINE_VERSION = "0.1.0";

export type Action = "allow" | "deny";
export type Protocol = "tcp" | "udp" | "icmp" | "any";

/** Inclusive port range. `null` means "any port". */
export interface PortRange {
  from: number;
  to: number;
}

export interface Rule {
  /** Stable identifier used for diffs and evidence. */
  id: string;
  name: string;
  action: Action;
  protocol: Protocol;
  /** IPv4 address or CIDR, or "any". */
  src: string;
  /** IPv4 address or CIDR, or "any". */
  dst: string;
  /** Destination ports; null = any. Ignored for icmp. */
  dstPorts: PortRange | null;
  enabled: boolean;
  comment?: string;
}

export interface Policy {
  name: string;
  /** Applied when no rule matches. "deny" is strongly recommended. */
  defaultAction: Action;
  rules: Rule[];
}

export interface Packet {
  protocol: Exclude<Protocol, "any">;
  src: string;
  dst: string;
  /** Required for tcp/udp, ignored for icmp. */
  dstPort?: number;
}

export type Severity = "info" | "low" | "medium" | "high" | "critical";

/** One explainable finding from analysis (shadowing, hints, ...). */
export interface Finding {
  code: string;
  severity: Severity;
  ruleId: string;
  /** Other rule involved, e.g. the rule that shadows this one. */
  relatedRuleId?: string;
  /**
   * Every other rule involved, in policy order. Set when several rules act
   * together, e.g. a rule shadowed by the union of earlier rules.
   * relatedRuleId is always the first entry, for older clients.
   */
  relatedRuleIds?: string[];
  message: string;
  recommendation: string;
}
