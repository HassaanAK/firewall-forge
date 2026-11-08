# Auth & audit review (Day 5)

**Scope.** Final review of authentication, authorization, CSRF, session handling
and the audit trail across the API — with particular attention to the three
surfaces added this sprint: the **report endpoint**, the **history evidence
view**, and **policy file import**.

**Method.** Code read of `server/src/api/*` and `server/src/repo/*`, cross-checked
against the automated suite. Every control below cites executable evidence; run
it with `npm test`.

**Result.** No unresolved critical **authorization, injection, secret-exposure
or unsafe-file-handling** defects. All **107** automated tests pass. The new
surfaces inherit the existing controls, and this review added executable
evidence covering them. The acceptance-gate security criterion is met.

## Controls reviewed

| Control | Enforced in | Verdict | Evidence (test) |
|---|---|---|---|
| Authentication required for all policy/admin routes | `app.ts` mounts `requireAuth`; sessions in `repo/users.ts` | ✅ | api.test "unauthenticated request is rejected"; report-api "requires authentication" |
| Login resists guessing & user enumeration | `routes/auth.ts` (10/15 min per IP, scrypt, constant-time dummy hash) | ✅ | api.test "rejects wrong password…" |
| Role hierarchy enforced server-side; UI only hides | `middleware.ts` `requireRole`, checked before rate limit | ✅ | api.test "viewer gets a generic denial…", "viewer cannot reach admin"; report-api "denies a viewer…" |
| Denials leak no protected data | generic 403 `{code,message}`, no details | ✅ | api.test "no protected data leaked"; report-api "…leaks no policy contents" |
| CSRF on state-changing requests (timing-safe) | `middleware.ts` `requireAuth` CSRF block | ✅ | api.test "rejects state-changing requests without a CSRF token" |
| Sessions: httpOnly, SameSite=Strict, Secure in prod, hash-only storage | `routes/auth.ts`, `repo/users.ts` | ✅ | threat-model #2; recovery test "sessions survive reopen" |
| Audit is append-only and attributed | `repo/db.ts` triggers; `repo/audit.ts` | ✅ | api.test "append-only at the database level" |
| Audit redacts secrets; never stores submitted values | `repo/audit.ts` `redact()`; `errors.ts` logs field paths only | ✅ | api.test "never stores passwords", "rejected input is audited…without the submitted values" |
| Safe errors (no stack traces; correlation ref only) | `errors.ts` | ✅ | api.test "invalid JSON returns a safe error, no stack trace" |
| Sensitive actions rate-limited per user | `middleware.ts` `sensitiveActionLimiter` | ✅ | api.test "rate limiting on sensitive actions" |

## This sprint's new surfaces

- **Report endpoint** `GET /policies/:id/report` — operator+, rate-limited, and
  audited (`policy.report`, with version + content SHA-256). It is a `GET`, so
  it carries no CSRF token by design; cross-site use is prevented by the
  `SameSite=Strict` session cookie (same model as the existing `export`). All
  user-controlled text in the HTML output is escaped, so a hostile rule name
  (e.g. `"<script>…"`) cannot inject markup. Generating a report is in-memory
  and persists nothing, so it adds no history noise.
  *Evidence:* `report-api.test.ts` (auth required; viewer denied + no leak;
  audited with hash; unsupported format → 400) and `report.test.ts`
  (escaping/no-injection; content-bound hash).

- **History evidence view** — read-only (viewer+). It renders only data already
  returned by `GET /policies/:id/results`; no new endpoint, no new data exposure.
  *Evidence:* `history.test.ts` pins that the results contract carries full,
  reproducible evidence and nothing more.

- **Policy file import** — client-only convenience. The chosen file is loaded
  into the editor; it still passes the full server-side `normalizePolicy`
  validation on save, so it is **not** a trust boundary. A 256 KB client guard
  mirrors the API body cap.
  *Evidence:* the save path is still gated by the existing T-final
  malformed/oversized tests in `api.test.ts`.

## Residual items (unchanged from the threat model, restated honestly)

- `GET`-based sensitive reads (`export`, `report`) rely on `SameSite=Strict` to
  resist cross-site use rather than a CSRF token. Keep the session cookie
  `SameSite=Strict`; loosening it would weaken these two reads.
- **No per-policy ownership**: any authenticated viewer can read any policy.
  This is by design — multi-tenant isolation is explicitly out of scope
  ([threat-model.md](threat-model.md) §Out of scope).
- In-memory rate limiting resets on restart; no at-rest encryption of the SQLite
  file (threat-model #11, #13 residual notes).

## Conclusion

The report, history and import work introduced no new authorization, injection,
secret-exposure or unsafe-file-handling defect. Controls are enforced on the
server and backed by passing tests. **Acceptance gate (security): met.**
