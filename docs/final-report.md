# Firewall Forge — Final report

Class 1 · Group 14 · Infrastructure and Software-Defined Security
Assembled by Member D, with sections from all members. 2026-11-30.

> Every claim below links to a test, a measurement, a screenshot or a document. All written sections are
> complete; the only item left before hand-in is the live demo (§10 — presenter names and two timed runs).

## 1. Summary

Firewall Forge is a local web application for designing a vendor-neutral firewall policy, finding
mistakes in it (shadowed, redundant and conflicting rules, over-broad permissions) and simulating how a
packet would be decided, with a full trace. It never touches a real network device
([limitations and ethics](limitations-and-ethics.md)).

| Acceptance gate (5-day plan) | Result | Evidence |
|---|---|---|
| All six functional requirements can be demonstrated | ✅ FR-1 to FR-6 shown in the worked example | `server/tests/worked-example.test.ts` W1–W11; screenshots S1–S13 |
| At least 80 % of automated tests pass | ✅ 193 / 193 (100 %) | [`evidence/test-run.txt`](evidence/test-run.txt) |
| Zero unresolved critical authorization, injection, secret-exposure or unsafe-file-handling defects | ✅ 0 open; 1 low defect found by adversarial testing and fixed (D-1) | [test plan: defects](test-plan.md#defects-found-during-testing); `server/tests/adversarial.test.ts` |
| Report states coverage, false positives, false negatives and decision latency | ✅ Section 5 | [`evidence/measurements.md`](evidence/measurements.md) |

## 2. Requirements and how they are met

| FR | Feature | Where | Demonstrated by |
|---|---|---|---|
| FR-1 | Rule editor with validation and normalization | `server/src/engine/validate.ts`, `client/src/components/RuleEditor.tsx` | `client/src/policy.test.ts`; ADV-11; W3 |
| FR-2 | Shadow / redundancy / conflict detection, including union shadowing | `server/src/engine/shadow.ts`, `coverage.ts` | T2, T3, labelled set; W1, W4, W7 |
| FR-3 | Least-privilege hints with admin-set thresholds | `server/src/engine/hints.ts` | labelled set; W9–W10 |
| FR-4 | Packet simulator (first match + trace) | `server/src/engine/simulate.ts` | T1; W2, W4 |
| FR-5 | Version comparison | `server/src/engine/diff.ts` | T5; W5 |
| FR-6 | Export (JSON, iptables-style, SHA-256) and sanitized report | `server/src/engine/export.ts`, `report.ts`, `server/src/report/report.ts` | FR-6.R1–R10; ADV-7; W8 |

## 3. Architecture

Firewall Forge is a single local Node process with a layered design, so security logic never lives in the UI
([architecture.md](architecture.md)). Requests flow down the layers and only validated, normalized data moves on:

| # | Layer | Location | Responsibility |
|---|---|---|---|
| 1 | Browser interface | `client/` | React UI: input forms, explainable results, history, filters. No security decisions. |
| 2 | API / service | `server/src/api/` | Express: sessions, role checks, CSRF, rate limiting, size/type limits, stable error codes. |
| 3 | Security engine | `server/src/engine/` | Pure functions: validate → analyze → simulate → diff → export. |
| 3a | Report renderer | `server/src/report/` | Pure function: sanitized, self-contained HTML report (escaped text, CSP, no personal data). |
| 4 | Repository | `server/src/repo/` | SQLite via parameterized queries: versioned policies, stored results, append-only audit. |
| 5 | Test fixtures | `fixtures/` | Safe synthetic policies, including one with seeded mistakes. |

**Data flow and trust boundaries** (full diagram in [architecture.md](architecture.md#data-flow-and-trust-boundaries)).
Two boundaries matter. **TB1 (browser → API):** everything crossing it is untrusted, so the API validates type,
size, structure and fields — and checks session, CSRF token and role — before any engine call. **TB2 (process →
disk):** only the repository touches SQLite, always with prepared statements; passwords are scrypt hashes and
session tokens are stored only as SHA-256 hashes. Each analysis and simulation is written to `results` with the
engine version and the inputs it used, and every security-relevant action to the append-only `audit_events` table,
so any decision can be reproduced and traced to who ran it.

**Data model.** The schema is defined once as the `SCHEMA` string in `server/src/repo/db.ts` (single source of
truth): `users`, `sessions`, `policies` / `policy_versions`, `results`, `settings` and `audit_events`, the last
protected by triggers that abort any `UPDATE` or `DELETE`.

## 4. Security design and threat model

The threat model ([threat-model.md](threat-model.md)) lists 16 threats by STRIDE. 13 are mitigated
and tested, 3 are partial and accepted (no at-rest encryption of the database file, dependency audit is
report-only, Unicode bidi characters in names can spoof display). The authentication and audit review is in
[auth-audit-review.md](auth-audit-review.md).

Adversarial testing (Day 4, `server/tests/adversarial.test.ts`) attacked the running API with 15 cases:

| Case | Attack | Result |
|---|---|---|
| ADV-1–3 | SQL injection in the URL path, the login form and the audit filter | Rejected or treated as text; no data leaked |
| ADV-4 | Prototype pollution via `__proto__` / `constructor` keys | 400 `VALIDATION_FAILED`; prototype untouched |
| ADV-5 | Newline / control characters in names and comments | 400; **found D-1** (version comment), fixed |
| ADV-6–7 | Injection into the iptables export; path traversal in the download filename | Rejected / filename sanitized |
| ADV-8–9 | Forged, tampered and logged-out session cookies; another session's CSRF token | 401 / 403, audited |
| ADV-10 | Privilege escalation through extra fields and admin routes | Ignored / 403 |
| ADV-11–13 | Type confusion, 501 rules, 5 000-level nesting, wrong content types | 400 / 413 / 415 with stable codes |
| ADV-14 | Hostile 500-rule policy through the API | Analysed in well under 5 s |
| ADV-15 | Unknown endpoints and methods | Safe 404 envelope |

Every case also checks that the response contains no stack trace or file path.

## 5. Evaluation

Produced by `npm run coverage` and `npm run measure`; full tables in
[evidence/measurements.md](evidence/measurements.md). Fixed random seeds, so findings are reproducible.

| Metric | Result | Method |
|---|---|---|
| Automated tests | 193 / 193 pass (server 145, client 48) | `npm test` |
| Code coverage (server) | lines 93.67 %, branches 92.61 %, functions 95.91 % | `@vitest/coverage-v8` |
| False positives | 0 on the labelled set (18 policies, 36 labels); 0 vs oracle on 1 000 random policies | `fixtures/labelled`, brute-force first-match oracle |
| False negatives | 0 on the labelled set; 0 vs oracle (1 699 true order findings) | same |
| Precision / recall | 1.0 / 1.0 for all 8 finding codes | labelled set |
| Decision latency — analysis | 500 rules: p95 33 ms, about 150× inside the 5 s budget | 15 runs per size, realistic and hostile policies |
| Decision latency — one packet | 500 rules: p95 2.6 ms, inside the 5 ms budget | 5 000 random packets per size |

**How far to trust these numbers.** The labelled set and random policies were written by the team, so
0 FP / 0 FN shows the engine agrees with our definitions and with an independent brute-force oracle, not
that it matches every vendor's semantics. Latency was measured on one machine (see the header of
`measurements.md`), so the figures are a budget check, not a performance guarantee.
The full discussion of how far these numbers can be trusted — the size and synthetic
nature of the labelled set, the shared-blind-spot risk of the same member writing the
engine and the labels, the two checks that reduce it, and the ways the oracle is not
fully independent — is in
[limitations-and-ethics.md §3](limitations-and-ethics.md#3-how-far-the-test-results-can-be-trusted).

## 6. Testing

Test plan, mandatory cases T1–T5 and T-final, the results log, defects found and the clean-laptop
check: [test-plan.md](test-plan.md). The proposal's worked example runs end to end as an automated
test (`worked-example.test.ts`), so the demo script cannot drift from the code.

## 7. User and administrator documentation

- [User guide](user-guide.md) — checked against the final UI on 2026-11-28 by walking §4 step by step in
  Microsoft Edge (all 11 steps gave the result the guide states); screenshots S3, S6 and S13 come from that run
- [Administrator guide and recovery steps](admin-guide.md) — install, configuration, roles, thresholds, audit
  log, backups and recovery; checked against the source on 2026-11-30 (its code references — `AdminPage.tsx`
  thresholds/audit, the `RANK` role hierarchy in `middleware.ts`, `config.ts` settings, `audit.ts` redaction and
  the append-only `audit_events` triggers in `db.ts` — all match the shipped code)
- [Setup guide](../README.md#quick-start), including the clean-laptop notes

## 8. Limitations and ethics

Full statement: [limitations-and-ethics.md](limitations-and-ethics.md).

**Limitations.** Firewall Forge analyses one ordered rule list under first-match
semantics and nothing else. It is IPv4-only, stateless, and models a packet as just
protocol, source, destination and destination port: no NAT, zones, interfaces,
direction, source ports, ICMP types, time-based rules, application-layer matching,
chains or object groups ([§1](limitations-and-ethics.md#1-what-the-engine-does-not-model)).
A policy this tool calls clean can therefore still behave differently on a real device.
Within that model the order findings are exact and agree with an independent oracle, but
the least-privilege hints are heuristics tied to two admin-set thresholds and a fixed list
of six sensitive services, so they will miss exposures outside it
([§2](limitations-and-ethics.md#2-limits-of-the-individual-features)). The iptables-style
export is illustrative and has never been loaded onto a device. The 0 FP / 0 FN result in
§5 above is measured against our own 18-policy labelled set and a brute-force oracle that
shares the engine's address parser — it shows internal consistency with our definitions,
not agreement with any vendor's semantics
([§3](limitations-and-ethics.md#3-how-far-the-test-results-can-be-trusted)). The
application itself is local-only, stores nothing encrypted at rest, and keeps rate limits
in memory ([§4](limitations-and-ethics.md#4-security-limits-of-the-application)).

**Ethics.** Every fixture uses RFC 1918 private and RFC 5737 documentation addresses; no
real organisation's network, rules or traffic were used at any point. The tool is dual-use
— something that finds gaps in a policy could help someone probe a policy they should not
see — and is constrained by design: it only reads policies a signed-in user supplies, it
never probes, scans or emits traffic (the simulator is pure calculation), and every
analysis, simulation and export is written to an append-only audit log against the user who
ran it. Findings are advice for a human reviewer, not authority: a clean result can give
false confidence given the modelling limits above, so no export should reach a real
firewall without the owner's normal review. The audit log deliberately records usernames
and IP addresses for accountability while never storing passwords, tokens or the values of
rejected input; because it is append-only, a real deployment would need a retention policy
that this course project does not have
([§5](limitations-and-ethics.md#5-ethics), [§6](limitations-and-ethics.md#6-responsible-use)).

## 9. Team contributions

| Member | Area | Main deliverables |
|---|---|---|
| A | Backend, data, auth | API, auth, audit trail, report endpoint, history evidence, admin guide, auth/audit review |
| B | Security engine | Union shadow detection, labelled policy set, FP/FN analysis, limitations and ethics statement |
| C | Frontend, reporting | Table rule editor, dashboard filters, HTML report, accessibility, user guide |
| D | QA, packaging | Measurement script, latency/coverage/FP/FN measurements, worked-example test, adversarial tests, results log, threat-model update, clean-laptop install, this report |

## 10. Demo plan (10–15 minutes)

Follows the worked example, and each person presents a part they did not build (so everyone understands the
whole system). Suggested rotation below — **edit the names**; the only rule is that no one presents what they
built (C takes two short segments to spread five parts across four speakers). Two timed run-throughs still need
to be recorded to confirm the 10–15 minute budget.

| Minutes | Part | Built by | Suggested presenter |
|---|---|---|---|
| 0–2 | Problem, architecture | A | C |
| 2–6 | Worked example W1–W6 (find the conflict, fix it, prove it with simulation and diff) | B | A |
| 6–8 | Flawed policy, filters, HTML report (W7–W8) | C | D |
| 8–10 | Admin, audit, viewer denial (W9–W11) | A | B |
| 10–12 | Evaluation numbers, adversarial testing, limitations | D (eval), B (limits) | C |
| 12–15 | Questions | — | All |
