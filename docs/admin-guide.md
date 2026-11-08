# Administrator guide

For the person who installs Firewall Forge, manages its configuration and reviews the audit log.
For day-to-day use of the editor, analysis and reports, see the [user guide](user-guide.md).

## 1. Install and first run

Requirements: Node.js 20 or newer, and Git. Works on Windows, macOS and Linux.

```bash
npm install
cp .env.example .env        # Windows PowerShell: copy .env.example .env
npm run seed                # creates admin / operator / viewer and loads the sample policies
npm run dev                 # API on 127.0.0.1:4000, UI on http://localhost:5173
```

`npm run seed` prints a generated password for each account **once**. Store them safely; only password hashes are
kept. To choose the passwords yourself, set `SEED_ADMIN_PASSWORD`, `SEED_OPERATOR_PASSWORD` and
`SEED_VIEWER_PASSWORD` in `.env` before seeding. Seeding again never changes existing accounts.

For a single-port demo build: `npm run build && npm start -w server`, then open <http://127.0.0.1:4000>.

Check that everything works with `npm test` (server and client tests) and `npm run typecheck`.

## 2. Configuration (`.env`)

| Setting | Default | Meaning |
|---|---|---|
| `PORT` | `4000` | API port. The server only listens on 127.0.0.1. In development, also change the proxy target in `client/vite.config.ts`. |
| `DB_PATH` | `data/firewall-forge.db` | SQLite file, relative to the repository root. |
| `SESSION_TTL_MINUTES` | `60` | How long a sign-in lasts. |
| `MAX_BODY_KB` | `256` | Largest accepted request (policies are also limited to 500 rules). |
| `SENSITIVE_ACTIONS_PER_MINUTE` | `60` | Per-user limit on saving, analyzing, simulating, exporting, downloading reports and changing settings. |
| `SEED_*_PASSWORD` | empty | Optional fixed passwords for the seeded accounts. |

`.env` holds secrets and is ignored by Git: never commit it. Leave `NODE_ENV` unset for local use; production mode
marks the session cookie `Secure`, which needs HTTPS.

Restart the server after changing `.env`.

## 3. Accounts and roles

The seed creates one account per role: `admin`, `operator` and `viewer`. See the role table in the
[user guide](user-guide.md#1-roles). All permission checks happen on the server.

There is no screen yet for adding users or resetting passwords (it is on the roadmap). Until then, see
[recovery](#7-recovery) if a password is lost.

## 4. Analysis thresholds

**Admin & audit → Least-privilege thresholds** controls two least-privilege hints:

| Threshold | Default | Effect |
|---|---|---|
| Broad network if prefix shorter than / *n* | 16 | An allow rule whose source or destination is wider than this gets `BROAD_NETWORK`. |
| Wide port range if more than *n* ports | 100 | An allow rule opening more ports than this gets `WIDE_PORT_RANGE`. |

Saving asks for confirmation, because it changes every future analysis. The change is recorded as `config.change`
with the values before and after. Each analysis stores the thresholds it used, so older results keep their
meaning.

**Showing that a change is traceable:** analyze a policy, change a threshold, analyze the same version again, then
tick both analyses in **History** and choose **Compare selected**. The threshold row is marked as changed, next to
any findings that appeared or disappeared, and the audit log shows the `config.change` event between the two
`policy.analyze` events.

## 5. Audit log

**Admin & audit → Audit log** shows the latest 100 events, newest first, filterable by outcome (`success`,
`failure`, `denied`). The API can return up to 500 and filter by action:
`GET /api/admin/audit?action=policy.report&limit=500`.

Every event has a time (UTC), actor, action, outcome, target, details and client IP.

| Action | When | Details recorded |
|---|---|---|
| `auth.login` | Sign-in. `failure` = wrong username or password; `denied` = too many attempts. | — |
| `auth.logout` | Sign-out. | — |
| `authz.deny` | Someone tried an action their role does not allow. | role, required role, endpoint |
| `csrf.reject` | A state-changing request without a valid CSRF token. | endpoint |
| `rate_limit` | A user exceeded the per-minute limit (logged once per minute per user). | endpoint |
| `request.rejected` | Invalid input (bad JSON, failed validation, too large, wrong type). | error code and the **names** of rejected fields, never their values |
| `request.error` | Unexpected server error. | error code and `ref` (matches the server log) |
| `policy.create` / `policy.duplicate` | A policy was created, or an identical one already existed. | version, rule count, SHA-256 |
| `policy.version.create` / `policy.version.duplicate` | A version was saved, or it was identical to the latest. | version, SHA-256 |
| `policy.analyze` | An analysis ran. | version, result id, severity counts |
| `policy.simulate` | A simulation ran. | version, result id, decision, deciding rule |
| `policy.export` | JSON or iptables-style export. | version, format, SHA-256 of the file |
| `policy.report` | Sanitized report downloaded. | version, format, SHA-256 of the file, severity counts |
| `config.change` | Thresholds changed. | before and after |
| `user.create` | An account was created by the seed script. | username, role |

**What is never logged:** passwords, session tokens, CSRF tokens, or the values of rejected input. Keys that look
like secrets are replaced with `[REDACTED]`.

**Tamper resistance:** the database refuses to edit or delete audit rows (append-only triggers). There is no
retention limit, so the table grows over time; see [limitations](limitations-and-ethics.md#4-security-limits-of-the-application).

**Verifying a file someone sends you:** compute its SHA-256 (see the [user guide](user-guide.md#35-export-and-report-fr-6))
and look for the same value in a `policy.export` or `policy.report` event. That event tells you who produced it,
when, and from which version.

## 6. Backups

All data (accounts, policies, versions, results, settings, audit log) is in the SQLite file at `DB_PATH`, plus
`-wal` and `-shm` files next to it while the server runs.

**Back up:**
1. Stop the server with **Ctrl+C**. It closes the database cleanly and writes any pending changes into the main file.
2. Copy `data/firewall-forge.db` somewhere safe.

**Restore:** stop the server, replace the `.db` file with the backup (delete any `-wal` / `-shm` files left
beside it), and start the server.

The database file is not encrypted. Anyone who can copy it can read rule data and the audit log (password and
session hashes are not reversible). Keep backups as private as the laptop itself.

## 7. Recovery

| Problem | What to do |
|---|---|
| Server stopped or the laptop restarted | Start it again (`npm run dev`, or `npm start -w server`). Policies, results, settings and the audit log are kept, and signed-in sessions stay valid until they expire. Rate-limit counters start again from zero. |
| A user sees `INTERNAL` with a `ref` code | Search the server terminal output for `[ref]`. That line has the full error, which is never shown to users. A `request.error` audit event has the same ref. |
| Users get `RATE_LIMITED` | Wait one minute, or raise `SENSITIVE_ACTIONS_PER_MINUTE` and restart. Sign-in limits reset after 15 minutes or on restart. |
| Port already in use | Stop the other program, or set another `PORT` (and update the proxy in `client/vite.config.ts` for development). |
| A seeded password is lost | There is no reset screen yet. If it was set with `SEED_*_PASSWORD`, it is in `.env`. Otherwise: stop the server, move the database file aside (keep it as a record), set the `SEED_*_PASSWORD` values, and run `npm run seed` to start a fresh database. Import policies from earlier JSON exports if needed. |
| Database file damaged or deleted | Restore the latest backup (section 6). Without a backup, run `npm run seed` for a fresh database and re-import exported policies. |
| `npm install` fails | Check `node --version` is 20 or newer, then delete `node_modules` and run `npm ci`. |
| `.env` lost | Copy `.env.example` to `.env` and set the values again. Existing accounts keep their passwords. |
| A secret was committed by mistake | Remove it from the repository history and treat it as exposed. For seeded passwords, start a fresh database with new `SEED_*_PASSWORD` values (see "A seeded password is lost"). |

## 8. Security checklist before a demo

- `npm test` and `npm run typecheck` pass.
- `.env` exists, is not committed, and the seeded passwords are not the examples from the docs.
- The server is reached only on `127.0.0.1` or `localhost`.
- Sample data only: private (RFC 1918) and documentation addresses, no real company rules.
- After the demo, keep or delete the database deliberately; it contains the audit log of the session.
