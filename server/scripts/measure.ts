/**
 * Day-1/2 D: measurement script for the final report.
 *
 *   npm run measure            (from the repo root, or inside server/)
 *   npm run coverage           (run first if you want the coverage section filled)
 *
 * Measures, with fixed random seeds so the numbers are reproducible:
 *   1. False positives / false negatives per finding code on the labelled set (fixtures/labelled).
 *   2. False positives / false negatives of SHADOWED / REDUNDANT / CONFLICT on random policies,
 *      against the brute-force first-match oracle (tests/helpers/oracle.ts).
 *   3. Decision latency: analyzePolicy and simulatePacket on 50 … 500-rule policies
 *      (realistic and hostile), reported as mean / p50 / p95 / max.
 *   4. Code coverage, read from coverage/coverage-summary.json if `npm run coverage` was run.
 *
 * Writes docs/evidence/measurements.json and docs/evidence/measurements.md, and prints a summary.
 * Exit code 1 if any false positive / negative is found or a latency budget is exceeded,
 * so the script can be used as a gate in CI.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { analyzePolicy, ENGINE_VERSION, normalizePolicy, simulatePacket, type Packet, type Policy } from "../src/engine/index.js";
import { findingKey, oracleOrderFindings } from "../tests/helpers/oracle.js";

const SERVER_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ROOT = path.resolve(SERVER_DIR, "..");
const OUT_DIR = path.join(ROOT, "docs", "evidence");

/** Budgets from the proposal: one analysis of the maximum policy (500 rules) and one packet decision. */
const BUDGET = { analyzeP95Ms: 5000, simulateP95Ms: 5 };
const ORDER_CODES = new Set(["SHADOWED", "REDUNDANT", "CONFLICT"]);
const quick = process.argv.includes("--quick");

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/** Small fast deterministic PRNG so every run measures the same policies. */
function mulberry32(seed: number) {
  return () => {
    seed |= 0;
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function stats(samples: number[]) {
  const s = [...samples].sort((a, b) => a - b);
  const at = (q: number) => s[Math.min(s.length - 1, Math.floor(q * s.length))];
  const mean = s.reduce((a, b) => a + b, 0) / s.length;
  const r = (n: number) => +n.toFixed(4);
  return { n: s.length, meanMs: r(mean), p50Ms: r(at(0.5)), p95Ms: r(at(0.95)), maxMs: r(s[s.length - 1]) };
}

function time<T>(fn: () => T): number {
  const t0 = performance.now();
  fn();
  return performance.now() - t0;
}

type Counts = { tp: number; fp: number; fn: number };
const ratio = (a: number, b: number) => (b === 0 ? null : +(a / b).toFixed(3));

// ---------------------------------------------------------------------------
// 1. labelled set
// ---------------------------------------------------------------------------

function measureLabelledSet() {
  const dir = path.join(ROOT, "fixtures", "labelled");
  const files = readdirSync(dir).filter((f) => f.endsWith(".json")).sort();
  const byCode = new Map<string, Counts>();
  const row = (code: string) => byCode.get(code) ?? byCode.set(code, { tp: 0, fp: 0, fn: 0 }).get(code)!;
  const mismatches: string[] = [];
  const latencies: number[] = [];

  for (const f of files) {
    const raw = JSON.parse(readFileSync(path.join(dir, f), "utf8"));
    const policy = normalizePolicy(raw.policy);
    let actual = new Set<string>();
    latencies.push(time(() => (actual = new Set(analyzePolicy(policy).findings.map(findingKey)))));
    const expected = new Set<string>(raw.expected.map((e: { finding: string }) => e.finding));
    for (const k of expected) {
      if (actual.has(k)) row(k.split(":")[0]).tp++;
      else (row(k.split(":")[0]).fn++, mismatches.push(`${raw.id} missed ${k}`));
    }
    for (const k of actual) if (!expected.has(k)) (row(k.split(":")[0]).fp++, mismatches.push(`${raw.id} unexpected ${k}`));
  }

  const perCode = [...byCode.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([code, c]) => ({ code, ...c, precision: ratio(c.tp, c.tp + c.fp), recall: ratio(c.tp, c.tp + c.fn) }));
  const total = perCode.reduce((t, c) => ({ tp: t.tp + c.tp, fp: t.fp + c.fp, fn: t.fn + c.fn }), { tp: 0, fp: 0, fn: 0 });
  return { policies: files.length, perCode, total, mismatches, analyzeLatency: stats(latencies) };
}

// ---------------------------------------------------------------------------
// 2. random policies vs brute-force oracle
// ---------------------------------------------------------------------------

function randomSmallPolicy(rand: () => number): Policy {
  const pick = <T>(xs: readonly T[]) => xs[Math.floor(rand() * xs.length)];
  const cidrs = ["any", "10.0.0.0/8", "10.0.0.0/16", "10.0.0.0/24", "10.0.0.0/25", "10.0.0.128/25", "10.0.0.0/26", "10.0.0.64/26", "10.0.0.7", "10.1.0.0/16"];
  const protocols = ["tcp", "udp", "icmp", "any"] as const;
  const rules = Array.from({ length: 2 + Math.floor(rand() * 7) }, (_, i) => {
    const protocol = pick(protocols);
    const from = 1 + Math.floor(rand() * 100);
    const ports = (protocol === "tcp" || protocol === "udp") && rand() < 0.7 ? { from, to: from + Math.floor(rand() * 100) } : null;
    return {
      id: `r${i}`,
      name: `rule ${i}`,
      action: rand() < 0.5 ? "allow" : "deny",
      protocol,
      src: pick(cidrs),
      dst: pick(cidrs),
      dstPorts: ports,
      enabled: rand() < 0.9,
    };
  });
  return normalizePolicy({ name: "random", defaultAction: "deny", rules });
}

function measureAgainstOracle(trials: number) {
  const rand = mulberry32(20261117);
  const counts: Record<string, Counts> = {};
  for (const code of ORDER_CODES) counts[code] = { tp: 0, fp: 0, fn: 0 };
  let truthTotal = 0;
  for (let t = 0; t < trials; t++) {
    const policy = randomSmallPolicy(rand);
    const truth = new Set(oracleOrderFindings(policy));
    const got = new Set(
      analyzePolicy(policy)
        .findings.filter((f) => ORDER_CODES.has(f.code))
        .map(findingKey),
    );
    truthTotal += truth.size;
    for (const k of truth) counts[k.split(":")[0]][got.has(k) ? "tp" : "fn"]++;
    for (const k of got) if (!truth.has(k)) counts[k.split(":")[0]].fp++;
  }
  const perCode = Object.entries(counts).map(([code, c]) => ({ code, ...c, precision: ratio(c.tp, c.tp + c.fp), recall: ratio(c.tp, c.tp + c.fn) }));
  const total = perCode.reduce((a, c) => ({ tp: a.tp + c.tp, fp: a.fp + c.fp, fn: a.fn + c.fn }), { tp: 0, fp: 0, fn: 0 });
  return { trials, truthFindings: truthTotal, perCode, total };
}

// ---------------------------------------------------------------------------
// 3. latency
// ---------------------------------------------------------------------------

/** Realistic: mostly specific /24 → host rules on distinct ports, a few broad ones. */
function realisticPolicy(n: number, rand: () => number): Policy {
  const rules = Array.from({ length: n }, (_, i) => {
    const broad = rand() < 0.05;
    const port = 1 + Math.floor(rand() * 10000);
    return {
      id: `r${i}`,
      name: `rule ${i}`,
      action: rand() < 0.8 ? "allow" : "deny",
      protocol: rand() < 0.85 ? "tcp" : "udp",
      src: broad ? "10.0.0.0/8" : `10.${Math.floor(rand() * 256)}.${Math.floor(rand() * 256)}.0/24`,
      dst: `172.16.${Math.floor(rand() * 256)}.${1 + Math.floor(rand() * 254)}`,
      dstPorts: { from: port, to: port + (rand() < 0.1 ? 100 : 0) },
      enabled: true,
    };
  });
  return normalizePolicy({ name: `realistic-${n}`, defaultAction: "deny", rules });
}

/** Hostile: every rule overlaps many others with alternating actions (worst case for union checks). */
function hostilePolicy(n: number): Policy {
  const rules = Array.from({ length: n }, (_, i) => ({
    id: `h${i}`,
    name: `hostile ${i}`,
    action: i % 2 ? "allow" : "deny",
    protocol: "tcp",
    src: `10.${i % 256}.0.0/16`,
    dst: "any",
    dstPorts: { from: 1 + (i % 1000), to: 2000 + (i % 1000) },
    enabled: true,
  }));
  return normalizePolicy({ name: `hostile-${n}`, defaultAction: "deny", rules });
}

function randomPacket(rand: () => number): Packet {
  const r = rand();
  const protocol = r < 0.45 ? "tcp" : r < 0.9 ? "udp" : "icmp";
  const ip = (a: number) => `${a}.${Math.floor(rand() * 256)}.${Math.floor(rand() * 256)}.${Math.floor(rand() * 256)}`;
  return {
    protocol,
    src: ip(rand() < 0.8 ? 10 : 192),
    dst: ip(rand() < 0.8 ? 172 : 10),
    ...(protocol === "icmp" ? {} : { dstPort: 1 + Math.floor(rand() * 65535) }),
  };
}

function measureLatency() {
  const sizes = quick ? [50, 500] : [50, 100, 250, 500];
  const analyzeRuns = quick ? 3 : 15;
  const packetRuns = quick ? 500 : 5000;
  const rand = mulberry32(42);
  type Row = { kind: string; rules: number; operation: string; findings?: number; unionLimit?: number } & ReturnType<typeof stats>;
  const rows: Row[] = [];

  for (const kind of ["realistic", "hostile"] as const) {
    for (const n of sizes) {
      const policy = kind === "realistic" ? realisticPolicy(n, rand) : hostilePolicy(n);
      analyzePolicy(policy); // warm-up (JIT), not counted
      const a: number[] = [];
      let findings = 0;
      let unionLimit = 0;
      for (let i = 0; i < analyzeRuns; i++) {
        a.push(
          time(() => {
            const res = analyzePolicy(policy);
            findings = res.findings.length;
            unionLimit = res.findings.filter((f) => f.code === "UNION_CHECK_LIMIT").length;
          }),
        );
      }
      rows.push({ kind, rules: n, operation: "analyzePolicy", findings, unionLimit, ...stats(a) });

      const packets = Array.from({ length: packetRuns }, () => randomPacket(rand));
      for (const p of packets.slice(0, 100)) simulatePacket(policy, p); // warm-up
      rows.push({ kind, rules: n, operation: "simulatePacket", ...stats(packets.map((p) => time(() => simulatePacket(policy, p)))) });
    }
  }
  return rows;
}

// ---------------------------------------------------------------------------
// 4. coverage
// ---------------------------------------------------------------------------

function readCoverage() {
  const file = path.join(SERVER_DIR, "coverage", "coverage-summary.json");
  if (!existsSync(file)) return null;
  const summary = JSON.parse(readFileSync(file, "utf8"));

  // Guard: on Windows the same source file can be recorded under two drive-letter
  // spellings (`c:\...` from the module graph, `C:\...` from the include glob).
  // v8 then counts every file twice — once real, once at 0 % — which halves the
  // totals. It happens when the command is started from a shell that lower-cases
  // the drive letter, such as Git Bash. Publishing that number would put a wrong
  // figure into measurements.md and the final report, so refuse it instead.
  const files = Object.keys(summary).filter((f) => f !== "total");
  const seen = new Map<string, string>();
  for (const f of files) {
    const key = f.toLowerCase();
    const first = seen.get(key);
    if (first) {
      console.error(
        `\n4. Coverage: REFUSED — '${path.basename(f)}' appears twice in coverage-summary.json ` +
          `under two spellings:\n     ${first}\n     ${f}\n` +
          `   Every file is counted twice, so the totals are about half the real value.\n` +
          `   Re-run \`npm run coverage\` from PowerShell or cmd (not Git Bash), then re-run this script.`,
      );
      return null;
    }
    seen.set(key, f);
  }

  const pick = (o: Record<string, { pct: number }>) => ({ lines: o.lines.pct, statements: o.statements.pct, functions: o.functions.pct, branches: o.branches.pct });
  const engine: Record<string, ReturnType<typeof pick>> = {};
  for (const [f, v] of Object.entries(summary)) if (f.includes(`${path.sep}engine${path.sep}`) || f.includes("/engine/")) engine[path.basename(f)] = pick(v as never);
  return { total: pick(summary.total), engine };
}

// ---------------------------------------------------------------------------
// run + write
// ---------------------------------------------------------------------------

console.log(`Firewall Forge measurements — engine ${ENGINE_VERSION}${quick ? " (quick mode)" : ""}\n`);

const labelled = measureLabelledSet();
console.log(`1. Labelled set: ${labelled.policies} policies, TP ${labelled.total.tp}, FP ${labelled.total.fp}, FN ${labelled.total.fn}`);
console.table(labelled.perCode);
for (const m of labelled.mismatches) console.log("   mismatch:", m);

const oracle = measureAgainstOracle(quick ? 100 : 1000);
console.log(`2. Random policies vs oracle: ${oracle.trials} policies, ${oracle.truthFindings} true order findings, FP ${oracle.total.fp}, FN ${oracle.total.fn}`);
console.table(oracle.perCode);

const latency = measureLatency();
console.log("3. Decision latency (ms)");
console.table(latency);

const coverage = readCoverage();
console.log(coverage ? `4. Coverage (server): lines ${coverage.total.lines}%, branches ${coverage.total.branches}%` : "4. Coverage: not found — run `npm run coverage` first");

const worst = (op: string) => Math.max(...latency.filter((r) => r.operation === op).map((r) => r.p95Ms));
const checks = {
  labelledZeroErrors: labelled.total.fp === 0 && labelled.total.fn === 0,
  oracleZeroErrors: oracle.total.fp === 0 && oracle.total.fn === 0,
  analyzeWithinBudget: worst("analyzePolicy") <= BUDGET.analyzeP95Ms,
  simulateWithinBudget: worst("simulatePacket") <= BUDGET.simulateP95Ms,
};

const result = {
  generatedAt: new Date().toISOString(),
  engineVersion: ENGINE_VERSION,
  environment: { node: process.version, platform: `${os.platform()} ${os.release()}`, cpu: os.cpus()[0]?.model ?? "unknown", cores: os.cpus().length },
  budgets: BUDGET,
  checks,
  labelled,
  oracle,
  latency,
  coverage,
};

mkdirSync(OUT_DIR, { recursive: true });
writeFileSync(path.join(OUT_DIR, "measurements.json"), JSON.stringify(result, null, 2) + "\n");
writeFileSync(path.join(OUT_DIR, "measurements.md"), toMarkdown(result));
console.log(`\nChecks: ${JSON.stringify(checks)}`);
console.log(`Wrote docs/evidence/measurements.json and docs/evidence/measurements.md`);
process.exit(Object.values(checks).every(Boolean) ? 0 : 1);

function toMarkdown(r: typeof result): string {
  const table = (rows: object[]) => {
    if (!rows.length) return "_none_\n";
    const cols = Object.keys(rows[0]);
    return [`| ${cols.join(" | ")} |`, `|${cols.map(() => "---").join("|")}|`, ...rows.map((x) => `| ${cols.map((c) => (x as Record<string, unknown>)[c] ?? "").join(" | ")} |`)].join("\n") + "\n";
  };
  const ok = (b: boolean) => (b ? "✅ pass" : "❌ fail");
  return `# Measurements

Generated by \`npm run measure\` on ${r.generatedAt} · engine ${r.engineVersion} · Node ${r.environment.node} · ${r.environment.platform} · ${r.environment.cpu} (${r.environment.cores} cores).
Random inputs use fixed seeds, so re-running on the same machine gives the same findings (latency varies slightly).

## Summary

| Metric | Result | Check |
|---|---|---|
| False positives (labelled set, ${r.labelled.policies} policies) | ${r.labelled.total.fp} | ${ok(r.checks.labelledZeroErrors)} |
| False negatives (labelled set) | ${r.labelled.total.fn} | ${ok(r.checks.labelledZeroErrors)} |
| False positives / negatives vs oracle (${r.oracle.trials} random policies, ${r.oracle.truthFindings} true findings) | ${r.oracle.total.fp} / ${r.oracle.total.fn} | ${ok(r.checks.oracleZeroErrors)} |
| Analysis latency, worst p95 (up to 500 rules) | ${worst("analyzePolicy")} ms (budget ${r.budgets.analyzeP95Ms} ms) | ${ok(r.checks.analyzeWithinBudget)} |
| Packet decision latency, worst p95 (up to 500 rules) | ${worst("simulatePacket")} ms (budget ${r.budgets.simulateP95Ms} ms) | ${ok(r.checks.simulateWithinBudget)} |
| Server line / branch coverage | ${r.coverage ? `${r.coverage.total.lines}% / ${r.coverage.total.branches}%` : "run `npm run coverage` first"} | — |

## 1. Labelled set (fixtures/labelled)

Precision = TP / (TP + FP), recall = TP / (TP + FN).

${table(r.labelled.perCode)}
${r.labelled.mismatches.length ? "Mismatches:\n\n" + r.labelled.mismatches.map((m) => `- ${m}`).join("\n") + "\n" : "No mismatches.\n"}
## 2. Order findings vs brute-force oracle

Ground truth comes from running the packet simulator over one packet per distinct region between rule boundaries (\`server/tests/helpers/oracle.ts\`).

${table(r.oracle.perCode)}
## 3. Decision latency

\`findings\` is the number of findings on that policy; \`unionLimit\` counts \`UNION_CHECK_LIMIT\` notices (the work budget was reached and the check fell back safely).

${table(r.latency)}
## 4. Coverage

${
  r.coverage
    ? `Whole server: lines ${r.coverage.total.lines}%, statements ${r.coverage.total.statements}%, functions ${r.coverage.total.functions}%, branches ${r.coverage.total.branches}%.\n\nEngine files:\n\n${table(Object.entries(r.coverage.engine).map(([file, v]) => ({ file, ...v })))}`
    : "Not measured in this run. Run `npm run coverage`, then `npm run measure` again.\n"
}`;
}
