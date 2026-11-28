# Threat model

Scope: the local web app (browser UI, Express API, SQLite file) as described in [architecture.md](architecture.md).
Method: STRIDE per trust boundary. Status: ✅ implemented in template · 🟡 partial · ⬜ to do.

| # | Threat (STRIDE) | Where | Mitigation | Evidence | Status |
|---|---|---|---|---|---|
| 1 | Password guessing (S) | `POST /auth/login` | Rate limit 10/15 min/IP; scrypt hashing; generic error; constant-time path for unknown users | `routes/auth.ts`, api test "wrong password"; ADV-2 | ✅ |
| 2 | Session theft / fixation (S) | Cookie | Random 256-bit token, httpOnly, SameSite=Strict, Secure in prod; only hash stored; server-side expiry; new token per login | `repo/users.ts`; ADV-8 (forged, tampered and logged-out cookies) | ✅ |
| 3 | Cross-site request forgery (T) | State-changing routes | Per-session CSRF token required in `X-CSRF-Token` header | api test "without CSRF"; ADV-9 (another session's token) | ✅ |
| 4 | Privilege escalation (E) | All routes | Server-side role check on every route; generic 403; denial logged | api test "viewer gets generic denial"; ADV-10; worked example W11 | ✅ |
| 5 | SQL injection (T) | Repository | Prepared statements only; ids are server-generated UUIDs and validated | `repo/*.ts`; ADV-1, ADV-2, ADV-3 | ✅ |
| 6 | Malformed / oversized input, DoS (D) | Body parsing, engine | JSON-only, 256 KB cap, strict zod schemas, max 500 rules | api tests "oversized", "malformed"; ADV-4, ADV-11–ADV-14; latency in `evidence/measurements.md` | ✅ |
| 7 | Export / log injection (T) | Export, report, audit | Names, rule comments and version comments reject control chars; rule ids restricted to `[A-Za-z0-9_-]`; filenames sanitized; the HTML report escapes every policy/rule name so a hostile name cannot inject markup | engine test T5.5; `report.test.ts`, `report-api.test.ts`; ADV-5, ADV-6, ADV-7 | ✅ |
| 8 | Audit tampering / repudiation (R) | `audit_events` | SQLite triggers block UPDATE/DELETE; actor, time, IP, outcome recorded; rejected and failed requests are logged with field paths only, never submitted values | api tests "append-only", "rejected input is audited" | ✅ |
| 9 | Secret / PII leakage via logs or errors (I) | Error handler, audit | No stack traces to clients (ref id only); audit redacts password/token keys | api tests "no stack trace", "never stores passwords"; every ADV case checks for no stack trace | ✅ |
| 10 | Wrong security decision trusted blindly (T) | Engine | Every finding/decision includes rule ids, reasons, trace and engine version; regression suite | engine tests T1–T5; labelled set and 1 000-policy oracle comparison: 0 FP / 0 FN (`evidence/measurements.md`) | ✅ |
| 11 | DB file copied from laptop (I) | Disk | Only hashes stored for passwords/tokens; `.db` gitignored | `.gitignore` | 🟡 (no at-rest encryption) |
| 12 | Dependency vulnerabilities (T/E) | npm packages | `npm audit` in CI | `.github/workflows/ci.yml` | 🟡 |
| 13 | Abuse of sensitive actions (D) | Save, analyze, simulate, export, report, settings | Per-user limit of 60 a minute, with one audit row per window; repeated submission returns the existing record | api tests "rate limiting", "repeated policy creation" | ✅ |
| 14 | Script injection through an exported report (T/E) | `GET /policies/:id/report` | Every policy text is HTML-escaped; the file declares CSP `default-src 'none'` and loads nothing from the network; sent as an attachment with `nosniff`; operator-only, rate limited, audited with SHA-256 | `report-html.test.ts` FR-6.R1, R2, R7; `report.test.ts`, `report-api.test.ts` | ✅ |
| 15 | Personal data leaked through a shared report (I) | `GET /policies/:id/report` | Report input types have no username/IP fields and the route copies fields one by one; no audit or session data; who exported is kept only in the audit log | `report-html.test.ts` FR-6.R8 (HTML, JSON and in-app formats) | ✅ |
| 16 | Spoofed display of rule names (S/T) | Names in UI and report | Unicode bidirectional-override characters (U+202A–U+202E, U+2066–U+2069) are not rejected, so a name can display differently from its bytes. Output is escaped, so no injection | review D-2 (`test-plan.md`) | 🟡 (accepted; could be rejected in `safeName`) |

Last reviewed: 2026-11-28 (Member D, final review on `main`; no new features since the adversarial tests ADV-1–ADV-15 in `server/tests/adversarial.test.ts`, evidence cross-checked by Member B's audit). One defect was found and fixed (D-1: control characters in version comments).

## Out of scope

Production hosting, real network devices, external targets, and multi-tenant isolation (per project brief).

## Residual risks

- Shadow and conflict detection share a work budget (`MAX_COVERAGE_WORK` per check, `MAX_POLICY_WORK` per policy) so a hostile 500-rule policy finishes in about a second. When it runs out, unfinished union checks are reported as `UNION_CHECK_LIMIT` (info) and unfinished conflict checks fall back to plain overlap, which may over-report `CONFLICT` but never hides one.
- Rate limiting is in-memory, so it resets on restart.
- Unauthenticated requests and login denials each write an audit row, so someone with network access could grow the audit table. The server listens locally, which limits this.
