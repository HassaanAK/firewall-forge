# Test plan

Run everything with `npm test`. Each test name starts with its case id so results can be quoted directly.
Acceptance gate: ≥ 80 % of automated tests passing, zero open critical authz / injection / secret / file-handling defects.

## Mandatory cases

| Case | What | Input | Expected | Test file |
|---|---|---|---|---|
| T1 | First-match behaviour | deny 10.0.0.5 above allow 10.0.0.0/24 | 10.0.0.5 → deny (rule `deny-host`), trace length 1; 10.0.0.6 → allow; no match → default | `server/tests/engine.test.ts` |
| T2 | Overlapping networks | allow /24 ports 80–90 vs deny /25 ports 85–100 | one `CONFLICT` finding on rule b citing rule a; disjoint /25s → none | `engine.test.ts` |
| T3 | Unreachable rules | `fixtures/flawed-policy.json` | `SHADOWED` f2 (by f1), `REDUNDANT` f3 (by f1); sample policy → none | `engine.test.ts` |
| T4 | IPv4 edge cases | 0.0.0.0, 255.255.255.255, 256.x, leading zeros, /0, /32, /33, host bits set, range boundary | accepted/rejected as listed; boundary address matches, next doesn't | `engine.test.ts` |
| T5 | Regression suite | both fixtures + diff + export | sample has 0 critical; every seeded mistake found; diff exact; export hash stable | `engine.test.ts` |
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
