/**
 * FR-4 Packet simulator: first-match evaluation with a full trace.
 */
import { compileRules, protocolCovers } from "./compiled.js";
import { parseIPv4, rangeContainsIp } from "./ip.js";
import { ENGINE_VERSION, type Action, type Packet, type Policy } from "./types.js";

export interface TraceStep {
  ruleId: string;
  index: number;
  matched: boolean;
  /** Why the rule did not match (first failing field), or "matched". */
  reason: string;
}

export interface SimulationResult {
  decision: Action;
  /** null when the default action decided. */
  matchedRuleId: string | null;
  matchedRuleIndex: number | null;
  explanation: string;
  trace: TraceStep[];
  engineVersion: string;
}

export function simulatePacket(policy: Policy, packet: Packet): SimulationResult {
  const src = parseIPv4(packet.src);
  const dst = parseIPv4(packet.dst);
  const trace: TraceStep[] = [];

  for (const c of compileRules(policy.rules)) {
    let reason = "matched";
    if (!protocolCovers(c.rule.protocol, packet.protocol)) reason = `protocol ${packet.protocol} != ${c.rule.protocol}`;
    else if (!rangeContainsIp(c.src, src)) reason = `src ${packet.src} not in ${c.rule.src}`;
    else if (!rangeContainsIp(c.dst, dst)) reason = `dst ${packet.dst} not in ${c.rule.dst}`;
    else if (
      packet.protocol !== "icmp" &&
      c.rule.dstPorts !== null &&
      (packet.dstPort! < c.ports.from || packet.dstPort! > c.ports.to)
    )
      reason = `port ${packet.dstPort} not in ${c.ports.from}-${c.ports.to}`;

    const matched = reason === "matched";
    trace.push({ ruleId: c.rule.id, index: c.index, matched, reason });

    if (matched) {
      return {
        decision: c.rule.action,
        matchedRuleId: c.rule.id,
        matchedRuleIndex: c.index,
        explanation: `Rule #${c.index + 1} "${c.rule.name}" (${c.rule.id}) is the first match → ${c.rule.action.toUpperCase()}`,
        trace,
        engineVersion: ENGINE_VERSION,
      };
    }
  }

  return {
    decision: policy.defaultAction,
    matchedRuleId: null,
    matchedRuleIndex: null,
    explanation: `No rule matched → default action ${policy.defaultAction.toUpperCase()}`,
    trace,
    engineVersion: ENGINE_VERSION,
  };
}
