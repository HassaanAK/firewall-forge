# API reference

All endpoints are under `/api`. Bodies are JSON. State-changing requests need the `X-CSRF-Token` header returned by login.

Errors always look like `{ "error": { "code": "VALIDATION_FAILED", "message": "...", "details": [...] } }`.
Saving, analyzing, simulating, exporting (including reports) and changing settings are limited per user (`SENSITIVE_ACTIONS_PER_MINUTE`, default 60); login is limited per IP.

Codes: `VALIDATION_FAILED` 400 · `UNAUTHENTICATED` 401 · `FORBIDDEN` / `CSRF_FAILED` 403 · `NOT_FOUND` 404 · `PAYLOAD_TOO_LARGE` 413 · `UNSUPPORTED_MEDIA_TYPE` 415 · `RATE_LIMITED` 429 · `INTERNAL` 500.

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/health` | — | Liveness |
| POST | `/auth/login` | — | `{username, password}` → sets cookie, returns `{user, csrfToken}` |
| POST | `/auth/logout` | any | End session |
| GET | `/auth/me` | any | Current user + CSRF token |
| GET | `/policies` | viewer | List policies |
| POST | `/policies` | operator | `{policy, comment?}` → create (v1); if a policy's latest version is identical, returns it with `200` and `unchanged: true` |
| GET | `/policies/:id?version=` | viewer | Get latest or specific version |
| GET | `/policies/:id/versions` | viewer | Version history |
| POST | `/policies/:id/versions` | operator | New version (no-op if identical → `unchanged: true`) |
| POST | `/policies/:id/analyze?version=` | operator | FR-2 + FR-3 findings |
| POST | `/policies/:id/simulate?version=` | operator | `{packet:{protocol,src,dst,dstPort?}}` → decision + trace |
| GET | `/policies/:id/diff?from=&to=` | viewer | FR-5 diff |
| GET | `/policies/:id/export?format=json\|iptables&version=` | operator | FR-6 file download, `X-Content-SHA256` header |
| GET | `/policies/:id/report?version=` | operator | FR-6 sanitized HTML report (attachment, `X-Content-SHA256` header, audited as `policy.report`): fresh analysis, rules, up to 20 recent simulations of that version, version history. No usernames or user IPs; all policy text escaped; CSP blocks scripts. Print to PDF from a browser. |
| GET | `/policies/:id/results` | viewer | Stored analyses/simulations |
| GET | `/admin/audit?outcome=&action=&limit=` | admin | Audit events |
| GET | `/admin/users` | admin | Users |
| GET / PUT | `/admin/settings`, `/admin/settings/hint-thresholds` | admin | Analysis thresholds (change is audited) |
