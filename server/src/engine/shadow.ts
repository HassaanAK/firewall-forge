/**
 * FR-2 Shadow / conflict detection.
 *
 * For every rule B and every earlier rule A:
 *   - A covers B, different action  → SHADOWED  (B is unreachable and its intent is reversed)
 *   - A covers B, same action       → REDUNDANT (B is unreachable but harmless)
 *   - A and B overlap, different action, A does not cover B → CONFLICT (order matters)
 *
 * If no single earlier rule covers B, the earlier rules are checked *together*
 * (see coverage.ts). When their union covers B, B is reported as SHADOWED (at
 * least one of them has the opposite action) or REDUNDANT (all share B's
 * action), and relatedRuleIds lists every rule that takes part of B's traffic.
 *
 * Limitation: if the union check exceeds its work budget (MAX_COVERAGE_WORK)
 * it stops and reports UNION_CHECK_LIMIT rather than guessing.
 */
import { compileRules, ruleCovers, rulesOverlap, type CompiledRule } from "./compiled.js";
import { MAX_COVERAGE_WORK, unionCoverage } from "./coverage.js";
import type { Finding, Policy } from "./types.js";

const label = (c: CompiledRule) => `#${c.index + 1} "${c.rule.name}" (${c.rule.action})`;

/** "#1 "a" (deny)", "#1 … and #2 …", "#1 …, #2 … and #3 …" */
function listRules(rules: CompiledRule[]): string {
  const parts = rules.map(label);
  return parts.length === 1 ? parts[0] : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
}

function unreachableFinding(b: CompiledRule, by: CompiledRule[]): Finding {
  const sameAction = by.every((a) => a.rule.action === b.rule.action);
  const first = by[0];
  const together = by.length > 1;
  const who = together ? `together, rules ${listRules(by)}` : `rule ${label(first)}`;
  const numbers = by.map((a) => `#${a.index + 1}`).join(", ");

  return {
    code: sameAction ? "REDUNDANT" : "SHADOWED",
    severity: sameAction ? "low" : "high",
    ruleId: b.rule.id,
    relatedRuleId: first.rule.id,
    relatedRuleIds: by.map((a) => a.rule.id),
    message: sameAction
      ? `Rule ${label(b)} can never match: ${who} already match${together ? "" : "es"} all of its traffic with the same action.`
      : `Rule ${label(b)} is unreachable: ${who} match${together ? "" : "es"} all of its traffic first.`,
    recommendation: sameAction
      ? `Remove rule #${b.index + 1}, or move it above rule #${first.index + 1} if it documents intent.`
      : `Move rule #${b.index + 1} above rule #${first.index + 1}, or narrow rule${together ? "s" : ""} ${numbers}.`,
  };
}

export function detectShadowing(policy: Policy): Finding[] {
  const compiled = compileRules(policy.rules);
  const findings: Finding[] = [];

  for (let j = 0; j < compiled.length; j++) {
    const b = compiled[j];
    const earlier = compiled.slice(0, j);

    // 1. A single earlier rule covers B: the simplest and clearest evidence.
    const coveringRule = earlier.find((a) => ruleCovers(a, b));
    if (coveringRule) {
      findings.push(unreachableFinding(b, [coveringRule]));
      continue;
    }

    // 2. Several earlier rules cover B only when taken together.
    const union = unionCoverage(b, earlier);
    if (union.status === "covered") {
      findings.push(unreachableFinding(b, union.contributors));
      continue;
    }
    if (union.status === "too-complex") {
      findings.push({
        code: "UNION_CHECK_LIMIT",
        severity: "info",
        ruleId: b.rule.id,
        message: `Rule #${b.index + 1} "${b.rule.name}" was not fully checked against the combined earlier rules: the check stopped at its work limit of ${MAX_COVERAGE_WORK} steps. It may still be unreachable.`,
        recommendation: `Test this rule with the packet simulator, or simplify the rules above it.`,
      });
    }

    // 3. B is reachable: report partial overlaps where order decides the outcome.
    for (const a of earlier) {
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
