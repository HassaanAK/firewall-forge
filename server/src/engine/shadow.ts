/**
 * FR-2 Shadow / conflict detection.
 *
 * For every rule B and every earlier rule A:
 *   - A covers B, different action  → SHADOWED  (B is unreachable and its intent is reversed)
 *   - A covers B, same action       → REDUNDANT (B is unreachable but harmless)
 *   - A and B overlap, different action, A does not cover B → CONFLICT (order matters),
 *     but only if A is the first match for some of the shared traffic. If rules
 *     above A already take all of it, A never decides B's packets: no conflict.
 *
 * If no single earlier rule covers B, the earlier rules are checked *together*
 * (see coverage.ts). When their union covers B, B is reported as SHADOWED (at
 * least one of them has the opposite action) or REDUNDANT (all share B's
 * action), and relatedRuleIds lists every rule that takes part of B's traffic.
 *
 * Limitations: the checks share a work budget (MAX_COVERAGE_WORK per check,
 * MAX_POLICY_WORK per policy). When it runs out, an unfinished union check is
 * reported as UNION_CHECK_LIMIT rather than guessed, and an unfinished conflict
 * check falls back to plain overlap (may over-report CONFLICT, never under-report).
 */
import { compileRules, ruleCovers, rulesOverlap, type CompiledRule } from "./compiled.js";
import { MAX_COVERAGE_WORK, MAX_POLICY_WORK, unionCoverage, winsSharedTraffic, withBudget } from "./coverage.js";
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
  const budget = { left: MAX_POLICY_WORK };

  for (let j = 0; j < compiled.length; j++) {
    const b = compiled[j];
    const earlier = compiled.slice(0, j);

    // 1. Do the earlier rules, together, take all of B's traffic? The evidence is
    //    every earlier rule that is the first match for part of it, so a rule
    //    covered by a same-action rule but partly reversed by an opposite-action
    //    rule above it is SHADOWED, not REDUNDANT.
    const union = withBudget(budget, MAX_COVERAGE_WORK, (local) => unionCoverage(b, earlier, local));
    if (union.status === "covered") {
      findings.push(unreachableFinding(b, union.contributors));
      continue;
    }
    // Out of budget, but one earlier rule alone covers B: still certain it is unreachable.
    const coveringRule = union.status === "too-complex" ? earlier.find((a) => ruleCovers(a, b)) : undefined;
    if (coveringRule) {
      findings.push(unreachableFinding(b, [coveringRule]));
      continue;
    }
    if (union.status === "too-complex") {
      findings.push({
        code: "UNION_CHECK_LIMIT",
        severity: "info",
        ruleId: b.rule.id,
        message: `Rule #${b.index + 1} "${b.rule.name}" was not fully checked against the combined earlier rules: the analysis reached its work limit. It may still be unreachable.`,
        recommendation: `Test this rule with the packet simulator, or simplify the rules above it.`,
      });
    }

    // 2. B is reachable: report partial overlaps where order decides the outcome.
    //    "too-complex" counts as a conflict: an extra warning is safer than a missed one.
    for (let i = 0; i < earlier.length; i++) {
      const a = earlier[i];
      if (a.rule.action !== b.rule.action && rulesOverlap(a, b) && withBudget(budget, MAX_COVERAGE_WORK, (local) => winsSharedTraffic(a, b, earlier.slice(0, i), local)) !== false) {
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
