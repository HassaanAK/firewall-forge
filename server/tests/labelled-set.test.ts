/**
 * Labelled policy set (fixtures/labelled): scores the engine against
 * hand-written expected findings and reports true positives, false positives,
 * false negatives and coverage per finding code.
 *
 * The SHADOWED / REDUNDANT / CONFLICT labels are also re-derived by a
 * brute-force oracle that runs the packet simulator over every distinct
 * packet class, so a labelling mistake fails a test instead of skewing the
 * numbers. Hint labels follow the definitions in fixtures/labelled/README.md.
 */
import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { analyzePolicy, normalizePolicy, type Policy } from "../src/engine/index.js";
import { findingKey, oracleOrderFindings } from "./helpers/oracle.js";

interface LabelledCase {
  id: string;
  title: string;
  purpose: string;
  policy: Policy;
  expected: { finding: string; reason: string }[];
}

const DIR = new URL("../../fixtures/labelled/", import.meta.url);
const cases: LabelledCase[] = readdirSync(DIR)
  .filter((f) => f.endsWith(".json"))
  .sort()
  .map((f) => {
    const raw = JSON.parse(readFileSync(new URL(f, DIR), "utf8"));
    return { ...raw, policy: normalizePolicy(raw.policy) };
  });

const ORDER_CODES = new Set(["SHADOWED", "REDUNDANT", "CONFLICT"]);

const codeOf = (key: string) => key.split(":")[0];

describe("Labelled policy set", () => {
  it("has the expected shape and unique ids", () => {
    expect(cases.length).toBeGreaterThanOrEqual(15);
    expect(new Set(cases.map((c) => c.id)).size).toBe(cases.length);
    for (const c of cases) for (const e of c.expected) expect(e.reason.length, `${c.id} ${e.finding}`).toBeGreaterThan(0);
  });

  describe.each(cases.map((c) => [c.id, c] as const))("%s", (_id, c) => {
    it("order-dependent labels agree with the brute-force oracle", () => {
      const labelled = c.expected.map((e) => e.finding).filter((k) => ORDER_CODES.has(codeOf(k))).sort();
      expect(labelled).toEqual(oracleOrderFindings(c.policy));
    });
  });

  it("reports precision, recall and coverage per finding code", () => {
    type Row = { tp: number; fp: number; fn: number };
    const byCode = new Map<string, Row>();
    const row = (code: string) => byCode.get(code) ?? byCode.set(code, { tp: 0, fp: 0, fn: 0 }).get(code)!;
    const mismatches: string[] = [];
    let latencyMs = 0;

    for (const c of cases) {
      const t0 = performance.now();
      const actual = new Set(analyzePolicy(c.policy).findings.map(findingKey));
      latencyMs += performance.now() - t0;
      const expected = new Set(c.expected.map((e) => e.finding));

      for (const k of expected) {
        if (actual.has(k)) row(codeOf(k)).tp++;
        else (row(codeOf(k)).fn++, mismatches.push(`${c.id} missed      ${k}`));
      }
      for (const k of actual) if (!expected.has(k)) (row(codeOf(k)).fp++, mismatches.push(`${c.id} unexpected  ${k}`));
    }

    const table = [...byCode.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([code, r]) => ({
        code,
        ...r,
        precision: r.tp + r.fp ? +(r.tp / (r.tp + r.fp)).toFixed(3) : null,
        recall: r.tp + r.fn ? +(r.tp / (r.tp + r.fn)).toFixed(3) : null,
      }));
    console.log(`\nLabelled set: ${cases.length} policies, mean analysis latency ${(latencyMs / cases.length).toFixed(3)} ms`);
    console.table(table);
    if (mismatches.length) console.log("Mismatches:\n  " + mismatches.join("\n  "));

    // Coverage: every finding code the engine can emit is exercised by at least one label.
    const ENGINE_CODES = ["ALLOW_ALL", "BROAD_NETWORK", "CONFLICT", "DEFAULT_ALLOW", "REDUNDANT", "SENSITIVE_PORT_EXPOSED", "SHADOWED", "WIDE_PORT_RANGE"];
    const labelledCodes = new Set(cases.flatMap((c) => c.expected.map((e) => codeOf(e.finding))));
    expect(ENGINE_CODES.filter((code) => !labelledCodes.has(code))).toEqual([]);

    expect(mismatches).toEqual([]);
  });
});
