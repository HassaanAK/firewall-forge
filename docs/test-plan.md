# Test plan

Run everything with `npm test` (server and client suites). Each test name starts with its case id so results can be quoted directly.
Acceptance gate: ≥ 80 % of automated tests passing, zero open critical authz / injection / secret / file-handling defects.

## Mandatory cases

| Case | What | Input | Expected | Test file |
|---|---|---|---|---|
| T1 | First-match behaviour | deny 10.0.0.5 above allow 10.0.0.0/24 | 10.0.0.5 → deny (rule `deny-host`), trace length 1; 10.0.0.6 → allow; no match → default | `server/tests/engine.test.ts` |
| T2 | Overlapping networks | allow /24 ports 80–90 vs deny /25 ports 85–100 | one `CONFLICT` finding on rule b citing rule a; disjoint /25s → none | `engine.test.ts` |
| T2 (decided) | Conflict only where the earlier rule actually wins | overlap fully taken by a rule above (T2.3); partly taken (T2.4); 500 overlapping rules (T2.5) | no `CONFLICT` for T2.3; `CONFLICT` kept for T2.4; finishes in under 5 s | `union-shadow.test.ts` |
| T3 | Unreachable rules | `fixtures/flawed-policy.json` | `SHADOWED` f2 (by f1), `REDUNDANT` f3 (by f1); sample policy → none | `engine.test.ts` |
| T3 (union) | Rules hidden only by several earlier rules together | two /25s over a /24, split port ranges, tcp+udp+icmp over "any", three-way split; near misses (one-address gap, one-port gap, missing protocol, disabled rule, rule placed after); 499-rule hostile policy; 100 random policies checked against the simulator | `SHADOWED`/`REDUNDANT` with every covering rule in `relatedRuleIds`; near misses not flagged; hostile policy → `UNION_CHECK_LIMIT` in under 5 s; random policies: 0 false positives, 0 false negatives; 300 more random policies: every `SHADOWED`/`REDUNDANT`/`CONFLICT` equals the brute-force oracle (T3.13) | `server/tests/union-shadow.test.ts` |
| Labelled set | Engine accuracy per finding code | 18 policies in `fixtures/labelled/` with hand-written labels (order labels checked by the oracle) | every label found, nothing extra: 0 false positives, 0 false negatives; table printed by the test | `server/tests/labelled-set.test.ts` |
| T4 | IPv4 edge cases | 0.0.0.0, 255.255.255.255, 256.x, leading zeros, /0, /32, /33, host bits set, range boundary | accepted/rejected as listed; boundary address matches, next doesn't | `engine.test.ts` |
| T5 | Regression suite | both fixtures + diff + export | sample has 0 critical; every seeded mistake found; diff exact; export hash stable | `engine.test.ts` |
| FR-1 editor (client) | Table editor conversions | ports text (`443`, `8000-8080`, `any`, invalid), table ↔ JSON round trip, export re-import, server error paths | rows round-trip unchanged; bad ports/empty addresses caught before sending; JSON the table can't show is explained, not altered; server errors land on the submitted row | `client/src/policy.test.ts` |
| Dashboard (client) | Status, filters and result comparison | severity counts; severity/code/text filters; two analyses before/after a threshold change; two simulations; history filters | status follows the engine's severities (clean sample → "No issues found"); filters combine; findings matched by rule id, not position; threshold change shown as changed; decision change across versions shown | `client/src/results.test.ts` |
| FR-6 report | Sanitized HTML report | hostile rule name/comment/version comment; clean and flawed policies; 30 simulations; operator, viewer, unauthenticated, unknown version | injected markup shown as text (no active tags, CSP `default-src 'none'`, no links out); every finding with evidence + recommendation, engine version, thresholds, version SHA-256; clean policy → "No issues found"; at most 20 simulations; SHA-256 header = body = audit row; no usernames or user IPs; viewer → generic 403 (audited); 401/404/400 with stable codes | `server/tests/report-html.test.ts` (FR-6.R1–R10); in-app/JSON report and formats: `server/tests/report.test.ts`, `server/tests/report-api.test.ts` |
| T-final | Malformed/oversized, unauthorized, repeated submission, safe failure, restart | API calls | 400/413/401/403/429 with stable codes, no stack traces; duplicate version or policy not created; rejected requests audited without their values; data survives reopen | `server/tests/api.test.ts` |

## Results log (fill in for the report)

| Case | Date | Expected | Actual | Evidence (screenshot / log) | Pass/Fail |
|---|---|---|---|---|---|
| T1 | | | | | |
| T2 | | | | | |
| T3 | | | | | |
| T4 | | | | | |
| T5 | | | | | |
| T-final | | | | | |

## Metrics to report (rule-based project)

- **Coverage:** `npx vitest run --coverage` (add `@vitest/coverage-v8`).
- **False positives / negatives:** build a labelled set of policies in `fixtures/labelled/` with known mistakes; compare findings vs labels.
- **Decision latency:** time `simulatePacket` / `analyzePolicy` on a 500-rule policy (script TODO).
