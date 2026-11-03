/**
 * FR-5 Version comparison: what changed between two policy versions, by rule id.
 */
import type { Policy, Rule } from "./types.js";

export interface RuleChange {
  ruleId: string;
  fields: { field: keyof Rule; before: unknown; after: unknown }[];
}

export interface PolicyDiff {
  defaultActionChanged: { before: string; after: string } | null;
  added: Rule[];
  removed: Rule[];
  modified: RuleChange[];
  /** Rules that exist in both versions but at a different position. */
  moved: { ruleId: string; fromIndex: number; toIndex: number }[];
  unchangedCount: number;
}

const FIELDS: (keyof Rule)[] = ["name", "action", "protocol", "src", "dst", "dstPorts", "enabled", "comment"];

export function diffPolicies(before: Policy, after: Policy): PolicyDiff {
  const oldById = new Map(before.rules.map((r, i) => [r.id, { r, i }]));
  const newById = new Map(after.rules.map((r, i) => [r.id, { r, i }]));

  const added = after.rules.filter((r) => !oldById.has(r.id));
  const removed = before.rules.filter((r) => !newById.has(r.id));
  const modified: RuleChange[] = [];
  const moved: PolicyDiff["moved"] = [];
  let unchangedCount = 0;

  // Compare relative order among surviving rules so one insert doesn't flag everything as moved.
  const oldOrder = before.rules.filter((r) => newById.has(r.id)).map((r) => r.id);
  const newOrder = after.rules.filter((r) => oldById.has(r.id)).map((r) => r.id);

  for (const [id, { r: newRule, i: newIndex }] of newById) {
    const old = oldById.get(id);
    if (!old) continue;
    const fields = FIELDS.filter(
      (f) => JSON.stringify(old.r[f] ?? null) !== JSON.stringify(newRule[f] ?? null),
    ).map((field) => ({ field, before: old.r[field] ?? null, after: newRule[field] ?? null }));

    if (fields.length) modified.push({ ruleId: id, fields });
    if (oldOrder.indexOf(id) !== newOrder.indexOf(id)) moved.push({ ruleId: id, fromIndex: old.i, toIndex: newIndex });
    if (!fields.length && oldOrder.indexOf(id) === newOrder.indexOf(id)) unchangedCount++;
  }

  return {
    defaultActionChanged:
      before.defaultAction !== after.defaultAction
        ? { before: before.defaultAction, after: after.defaultAction }
        : null,
    added,
    removed,
    modified,
    moved,
    unchangedCount,
  };
}
