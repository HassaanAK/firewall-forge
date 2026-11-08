# API reference

All endpoints are under `/api`. Bodies are JSON. State-changing requests need the `X-CSRF-Token` header returned by login.

Errors always look like `{ "error": { "code": "VALIDATION_FAILED", "message": "...", "details": [...] } }`.
Saving, analyzing, simulating, exporting, reporting and changing settings are limited per user (`SENSITIVE_ACTIONS_PER_MINUTE`, default 60); login is limited per IP.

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
| GET | `/policies/:id/report?format=&version=` | operator | FR-6 sanitized report, audited as `policy.report`. No `format` → structured JSON for the in-app preview; `format=json` → the same JSON as a file; `format=html` → self-contained HTML with the fresh analysis, rules, up to 20 recent simulations of that version and version history (CSP blocks scripts; print to PDF from a browser). Downloads carry `Content-Disposition: attachment` + `X-Content-SHA256`. No usernames or user IPs; all policy text escaped. See [Report format](#report-format-get-policiesidreport). |
| GET | `/policies/:id/results` | viewer | Stored analyses/simulations |
| GET | `/admin/audit?outcome=&action=&limit=` | admin | Audit events |
| GET | `/admin/users` | admin | Users |
| GET / PUT | `/admin/settings`, `/admin/settings/hint-thresholds` | admin | Analysis thresholds (change is audited) |

## Report format (`GET /policies/:id/report`)

With no `format`, returns the structured report the UI renders:

```json
{
  "schema": "firewall-forge-report/v1",
  "engineVersion": "0.1.0",
  "generatedAt": "2026-11-08T10:00:00.000Z",
  "policy": { "policyId": "…", "name": "…", "version": 3, "defaultAction": "deny",
              "ruleCount": 3, "enabledCount": 2, "disabledCount": 1 },
  "summary": { "info": 0, "low": 1, "medium": 2, "high": 1, "critical": 0 },
  "totalFindings": 4,
  "thresholds": { "broadPrefix": 16, "widePortCount": 100 },
  "findings": [
    { "code": "SENSITIVE_PORT_EXPOSED", "severity": "high", "ruleId": "r1",
      "ruleName": "Allow SSH from anywhere", "relatedRuleIds": [],
      "message": "…", "recommendation": "…" }
  ]
}
```

Findings are ordered most-serious-first. With `format=json` the same report is returned
as a downloadable file. With `format=html` the download is the fuller FR-6 HTML report
(`server/src/report/report.ts`): the findings above plus the rules, up to 20 recent
simulations of that version and the version history, with a CSP of `default-src 'none'`.
Both downloads are sent with `Content-Disposition: attachment` and fingerprinted by the
`X-Content-SHA256` header, which is also recorded in the audit row.
