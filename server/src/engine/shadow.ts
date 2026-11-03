/**
 * FR-2 Shadow / conflict detection.
 *
 * For every rule B and every earlier rule A:
 *   - A covers B, different action  → SHADOWED  (B is unreachable and its intent is reversed)
 *   - A covers B, same action       → REDUNDANT (B is unreachable but harmless)
 *   - A and B overlap, different action, A does not cover B → CONFLICT (order matters)
 *
 * Known limitation (documented on purpose): this is pairwise. A rule that is
 * covered only by the *union* of several earlier rules is not reported yet.
 */
import { compileRules, ruleCovers, rulesOverlap } from "./compiled.js";
import type { Finding, Policy } from "./types.js";

export function detectShadowing(policy: Policy): Finding[] {
  const compiled = compileRules(policy.rules);
  const findings: Finding[] = [];

  for (let j = 0; j < compiled.length; j++) {
    const b = compiled[j];
    let unreachable = false;

    for (let i = 0; i < j && !unreachable; i++) {
      const a = compiled[i];
      if (ruleCovers(a, b)) {
        unreachable = true;
        const sameAction = a.rule.action === b.rule.action;
        findings.push({
          code: sameAction ? "REDUNDANT" : "SHADOWED",
          severity: sameAction ? "low" : "high",
          ruleId: b.rule.id,
          relatedRuleId: a.rule.id,
          message: sameAction
            ? `Rule #${b.index + 1} "${b.rule.name}" can never match: rule #${a.index + 1} "${a.rule.name}" already matches all of its traffic with the same action.`
            : `Rule #${b.index + 1} "${b.rule.name}" (${b.rule.action}) is unreachable: rule #${a.index + 1} "${a.rule.name}" (${a.rule.action}) matches all of its traffic first.`,
          recommendation: sameAction
            ? `Remove rule #${b.index + 1}, or move it above rule #${a.index + 1} if it documents intent.`
            : `Move rule #${b.index + 1} above rule #${a.index + 1}, or narrow rule #${a.index + 1}.`,
        });
      }
    }

    if (unreachable) continue;

    for (let i = 0; i < j; i++) {
      const a = compiled[i];
      if (a.rule.action !== b.rule.action && rulesOverlap(a, b)) {
        findings.push({
          code: "CONFLICT",
          severity: "medium",
          ruleId: b.rule.id,
          relatedRuleId: a.rule.id,
          message: `Rule #${b.index + 1} "${b.rule.name}" (${b.rule.action}) partially overlaps rule #${a.index + 1} "${a.rule.name}" (${a.rule.action}); for the overlapping traffic rule #${a.index + 1} wins.`,
          recommendation: `Confirm the order is intentional, or split the rules so they no longer overlap.`,
        });
      }
    }
  }

  return findings;
}
