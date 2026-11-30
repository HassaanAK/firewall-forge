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
| Worked example | The proposal's walkthrough (user guide §4), start to finish, through the real API | seeded sample + flawed policies; three roles | W1–W11 each give the result the guide promises: findings, ALLOW→DENY after the reorder, diff, history, report, threshold change, viewer denial | `server/tests/worked-example.test.ts` |
| Adversarial | Attacker inputs against the running API | SQL injection (path, login, audit filter), prototype pollution, newline/control-char injection, export-filename traversal, forged/logged-out cookies, cross-session CSRF token, role escalation, type confusion, 501 rules, deep nesting, wrong content type, hostile 500-rule policy, unknown routes | safe error envelope with a stable code and no stack trace; no data created or changed; hostile analysis under 5 s | `server/tests/adversarial.test.ts` (ADV-1–ADV-15) |

## Results log

First run on 2026-11-19 and re-run on 2026-11-28 on the final `main`, by Member D, with `npm test`, `npm run coverage` and `npm run measure` (Node v24.18.0, Windows 11).
Overall: **193 / 193 automated tests passed (100 %)** — server 145, client 48. Raw output: `docs/evidence/test-run.txt`.

| Case | Date | Expected | Actual | Evidence (screenshot / log) | Pass/Fail |
|---|---|---|---|---|---|
| T1 | 2026-11-19 | First match wins; 10.0.0.5 → deny by `deny-host`, trace length 1; no match → default | As expected | `engine.test.ts` T1.x in `docs/evidence/test-run.txt`; screenshots S2 → S4 (same packet: ALLOW by r2, then DENY by r4 after the reorder) | Pass |
| T2 | 2026-11-19 | One `CONFLICT` on b citing a; no conflict when overlap is already consumed; 500 overlapping rules < 5 s | As expected | `engine.test.ts`, `union-shadow.test.ts` T2.3–T2.5 | Pass |
| T3 | 2026-11-19 | `SHADOWED` f2, `REDUNDANT` f3; union cases flagged with every covering rule; near misses not flagged; 0 FP / 0 FN vs simulator | As expected; measurement: 0 FP / 0 FN on 1 000 random policies (1 699 true findings) | `union-shadow.test.ts` T3.x; `docs/evidence/measurements.md` §2; screenshot S7 (flawed policy: `SHADOWED` f2 under the high filter) | Pass |
| T4 | 2026-11-19 | Valid/invalid IPv4 and CIDR edge cases accepted/rejected as listed | As expected; also ADV-11 (type confusion) | `engine.test.ts` T4.x; `adversarial.test.ts` ADV-11 | Pass |
| T5 | 2026-11-19 | Sample: 0 critical; every seeded mistake found; diff exact; export hash stable | As expected; labelled set 36 TP / 0 FP / 0 FN | `engine.test.ts` T5.x; `labelled-set.test.ts`; `docs/evidence/measurements.md` §1 | Pass |
| T-final | 2026-11-19 | 400/413/401/403/415/429 with stable codes, no stack traces, no duplicates, rejected input audited, data survives restart | As expected; ADV-1–ADV-15 pass. **Defect found and fixed:** version comments accepted `\r\n` / control characters (ADV-5) — now rejected like names | `api.test.ts`, `adversarial.test.ts`; screenshot S9 | Pass |
| Worked example | 2026-11-19 | W1–W11 as written in the user guide | As expected, run without help | `worked-example.test.ts`; screenshots S1–S13 | Pass |

### Defects found during testing

| Id | Found by | Severity | Description | Status |
|---|---|---|---|---|
| D-1 | ADV-5 | Low | `POST /policies` and `/versions` accepted control characters (e.g. `\r\n`) in the version `comment`, unlike policy/rule names and rule comments. The comment is shown in history and the HTML report (escaped there), so impact was limited to log/report spoofing. | Fixed: `submitSchema` in `server/src/api/routes/policies.ts` now rejects control characters |
| D-2 | review | Info | Names may contain Unicode bidirectional-override characters (e.g. U+202E), which can make a rule name *display* differently from its bytes. Escaping prevents injection; only display spoofing remains. | Accepted, listed as residual risk in the threat model |
| D-3 | Member B evidence audit | **Critical** | A 1.8 MB `fixtures.zip` committed in `2d2541e` held a snapshot of the whole working tree, including `data/firewall-forge.db` — 3 user rows with scrypt password hashes, 2 session token hashes and 25 audit rows with usernames and IPs — plus `node_modules/` and `dist/`. `.gitignore` already excluded `data/*.db`; the archive carried it past that rule into the repository. Secret exposure, against threat 11 and the acceptance gate. | Fixed: archive deleted, `*.zip` added to `.gitignore`, the blob stripped from every commit with `git filter-repo`, and the three seeded accounts re-seeded with fresh passwords |
| D-4 | Member B evidence audit | Low | `npm run coverage` reports ~47.99 % instead of 93.67 % when started from Git Bash on Windows: the lower-cased drive letter in `cwd` makes v8 record every source file twice, once at 0 %. PowerShell and cmd are unaffected. Left unfixed in the runner because it is a Vitest/v8 path-casing quirk, not project code. | Mitigated: `measure.ts` now refuses a `coverage-summary.json` containing duplicate spellings rather than publishing the halved figure |
| D-5 | main re-run under parallel load (2026-11-30) | Low | ADV-14 timed the hostile 500-rule analysis end-to-end through the HTTP API against a 5 s wall-clock budget. On a 2–4 core laptop the default parallel `npm test` (~10 test files across worker processes) can starve that request's event loop, stretching the round-trip to ~19 s until the socket resets (`read ECONNRESET`), so the suite was not reproducible — even though the engine analyzes the same policy in ~10 ms (`docs/evidence/measurements.md` §3; identical generator to `measure.ts`'s `hostilePolicy`). A test-reliability defect, not an engine or API defect. | Fixed: ADV-14 now times `analyzePolicy` directly (measures compute, not HTTP wall-clock) while still asserting the endpoint returns a safe 200; `server/vitest.config.ts` sets `fileParallelism: false` so the suite does not oversubscribe CPU. Re-run: 193/193, reproducible including on a deliberately CPU-loaded machine. |

### Clean-laptop check (Day 5)

| Step | Command | Expected | Result |
|---|---|---|---|
| 1 | `node -v` | v20 or newer | Pass (v24.18.0) |
| 2 | `npm ci` | finishes without errors (better-sqlite3 installs a prebuilt binary) |Pass |
| 3 | `copy .env.example .env` then `npm run seed` | three users created, two policies loaded, passwords printed | Pass|
| 4 | `npm test` | all tests pass |Pass, 193/193 |
| 5 | `npm run dev` → http://localhost:5173 | login page loads; operator can sign in |Pass |
| 6 | `npm run build` then `npm start -w server` → http://127.0.0.1:4000 | same app on one port |Pass |

## Metrics to report (rule-based project)

All produced by one command, `npm run measure`, which writes `docs/evidence/measurements.md` and `measurements.json`
(fixed random seeds, so the findings are reproducible). Run `npm run coverage` first to include coverage.

- **Coverage:** `npm run coverage` (`@vitest/coverage-v8`; HTML report in `server/coverage/index.html`). 2026-11-28: server lines 93.67 %, branches 92.61 %, functions 95.91 %. Coverage settings are in `server/vitest.config.ts` (not CLI flags), so the number is the same on Windows, macOS and Linux (evidence audit F4).
- **False positives / negatives:** labelled set (`fixtures/labelled/`, 18 policies, 36 labels): 0 FP, 0 FN, precision and recall 1.0 for all 8 codes. Order findings vs brute-force oracle on 1 000 random policies: 0 FP, 0 FN.
- **Decision latency:** 500-rule policy, worst case of realistic and hostile: `analyzePolicy` p95 33 ms (budget 5 000 ms); `simulatePacket` p95 2.6 ms (budget 5 ms). Both are the figures `npm run measure` recorded on 2026-11-28; re-running on another machine moves them, so quote `measurements.md` §3 rather than these numbers if the run is repeated.
