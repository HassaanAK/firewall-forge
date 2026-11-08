# Administrator guide & recovery steps

For the person who installs Firewall Forge, manages its configuration and reviews the audit log.
For day-to-day use of the editor, analysis and reports, see the [user guide](user-guide.md).

Firewall Forge is a **single Node process over a local SQLite file**: there is no cloud service, no external API
and no AI component. Operating it means managing accounts, thresholds, the audit trail, and backups of one database
file. Every behaviour below is enforced in code; file references point at the source of truth.

## 1. Install and first run

Requirements: Node.js 20 or newer, and Git. Works on Windows, macOS and Linux.

```bash
npm install
cp .env.example .env        # Windows PowerShell: copy .env.example .env
npm run seed                # creates admin / operator / viewer and loads the sample policies
npm run dev                 # API on 127.0.0.1:4000, UI on http://localhost:5173
```

`npm run seed` (`server/src/repo/seed.ts`):

- Creates the three accounts **only if they do not already exist**. Re-running it is safe and never changes
  existing accounts.
- Uses `SEED_ADMIN_PASSWORD`, `SEED_OPERATOR_PASSWORD` and `SEED_VIEWER_PASSWORD` from `.env` if set; otherwise it
  generates a random password per account and **prints it once**. Store them safely.
- Loads the sample fixtures the first time only.

Passwords are stored as **scrypt** hashes (`server/src/repo/password.ts`, N=16384) and cannot be recovered.

For a single-port demo build: `npm run build && npm start -w server`, then open <http://127.0.0.1:4000>.

Check that everything works with `npm test` (server and client tests) and `npm run typecheck`.

## 2. Configuration (`.env`)

All configuration is environment variables read at startup (`server/src/config.ts`), set in `.env` in the
repository root.

| Setting | Default | Meaning |
|---|---|---|
| `PORT` | `4000` | API port. The server only listens on 127.0.0.1. In development, also change the proxy target in `client/vite.config.ts`. |
| `DB_PATH` | `data/firewall-forge.db` | SQLite file, relative to the repository root. |
| `SESSION_TTL_MINUTES` | `60` | How long a sign-in lasts. |
| `MAX_BODY_KB` | `256` | Largest accepted request; larger gets `413 PAYLOAD_TOO_LARGE` (policies are also limited to 500 rules). |
| `SENSITIVE_ACTIONS_PER_MINUTE` | `60` | Per-user limit on saving, analyzing, simulating, exporting, reports and changing settings. |
| `NODE_ENV` | unset | `production` marks the session cookie `Secure`, which needs HTTPS. Leave it unset for local use. |
| `SEED_*_PASSWORD` | empty | Optional fixed passwords for the seeded accounts. |

`.env` holds secrets and is ignored by Git: never commit it. Secrets (the database file, any fixed seed passwords)
stay on the server and are never sent to the browser.

Restart the server after changing `.env`.

## 3. Accounts and roles

The seed creates one account per role: `admin`, `operator` and `viewer`. Roles form a strict hierarchy,
`admin ⊃ operator ⊃ viewer` (`server/src/api/middleware.ts`, `RANK`). Every check runs on the **server**; the UI
only hides buttons it knows will be refused.

| Role | Can do |
|---|---|
| **viewer** | Read policies, versions, history, diffs and stored evidence. |
| **operator** | Everything a viewer can, plus create and edit policies, analyze, simulate, export and download reports. |
| **admin** | Everything an operator can, plus read the audit log, list users and change analysis thresholds. |

A denied request is logged as `authz.deny` with the actor and the route, never the protected record. See also the
role table in the [user guide](user-guide.md#1-roles).

There is no screen yet for adding users or resetting passwords (it is on the roadmap). Until then, see
[recovery](#8-recovery) if a password is lost.

## 4. Analysis thresholds

**Admin & audit → Least-privilege thresholds** (`client/src/pages/AdminPage.tsx`) controls two least-privilege
hints:

| Threshold | Default | Effect |
|---|---|---|
| Broad network if prefix shorter than / *n* | 16 | An allow rule whose source or destination is wider than this gets `BROAD_NETWORK`. |
| Wide port range if more than *n* ports | 100 | An allow rule opening more ports than this gets `WIDE_PORT_RANGE`. |

Saving asks for confirmation, because it changes every future analysis. The change is recorded as `config.change`
with the values before and after (`server/src/api/routes/admin.ts`). Each analysis stores the thresholds it used,
so older results keep their meaning.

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
| `policy.report` | Report previewed in the app (`format: "view"`) or downloaded (`html` / `json`). | version, format, SHA-256 of the file (downloads), severity counts |
| `config.change` | Thresholds changed. | before and after |
| `user.create` | An account was created by the seed script. | username, role |

**What is never logged:** passwords, session tokens, CSRF tokens, or the values of rejected input. Detail keys
matching `password|token|secret|cookie|authorization` are replaced with `[REDACTED]` before storage
(`server/src/repo/audit.ts`).

**Tamper resistance:** the audit trail is append-only at the database level: triggers abort any `UPDATE` or
`DELETE` on `audit_events` (`server/src/repo/db.ts`). There is no retention limit, so the table grows over time;
see [limitations](limitations-and-ethics.md#4-security-limits-of-the-application).

**Verifying a file someone sends you:** compute its SHA-256 (see the [user guide](user-guide.md#35-export-and-report-fr-6))
and look for the same value in a `policy.export` or `policy.report` event. That event tells you who produced it,
when, and from which version.

## 6. Security behaviours to know

- **Sessions:** an `httpOnly`, `sameSite=strict` cookie (and `Secure` when `NODE_ENV=production`). The raw token is
  **never stored**, only its SHA-256 (`server/src/repo/users.ts`). State-changing requests must echo the
  per-session CSRF token in the `x-csrf-token` header.
- **Rate limits:** sensitive actions are capped per user per minute (`SENSITIVE_ACTIONS_PER_MINUTE`); sign-in is
  capped at **10 attempts per 15 minutes per IP** (`server/src/api/routes/auth.ts`). Only the first denial in a
  window is logged, so a flood cannot also flood the audit log.
- **Safe errors:** clients always receive `{ error: { code, message } }` with a stable code, never a stack trace.
  Unexpected errors expose only a short correlation `ref` that also appears in the server console.

## 7. Backups

All data (accounts, policies, versions, results, settings, audit log) is in the SQLite file at `DB_PATH`. The
database runs in **WAL mode**, so while the server runs there are also `-wal` and `-shm` files next to it.

**Back up:**
1. Stop the server with **Ctrl+C**. It closes the database cleanly and writes pending changes into the main file.
2. Copy `data/firewall-forge.db` somewhere safe. If `data/firewall-forge.db-wal` or `-shm` are still present (for
   example after a crash), copy all three files together.

**Restore:** stop the server, replace the `.db` file with the backup (delete any `-wal` / `-shm` files left
beside it, unless they came from the same backup), and start the server.

The database file is not encrypted. Anyone who can copy it can read rule data and the audit log (password and
session hashes are not reversible). Keep backups access-controlled and as private as the laptop itself.

## 8. Recovery

| Problem | What to do |
|---|---|
| Server stopped or the laptop restarted | Start it again (`npm run dev`, or `npm start -w server`). WAL replays automatically; policies, results, settings and the audit log are kept, and signed-in sessions stay valid until they expire (test *"T-final: recovery after restart"* in `server/tests/api.test.ts`). Rate-limit counters start again from zero. |
| A user sees `INTERNAL` with a `ref` code | Search the server terminal output for `[ref]`. That line has the full error, which is never shown to users. A `request.error` audit event has the same ref. |
| Users get `RATE_LIMITED` | Wait one minute, or raise `SENSITIVE_ACTIONS_PER_MINUTE` and restart. Sign-in limits reset after 15 minutes or on restart. |
| Port already in use | Stop the other program, or set another `PORT` (and update the proxy in `client/vite.config.ts` for development). |
| A session may have been stolen | Force everyone to sign in again: stop the server, run `DELETE FROM sessions;` against `DB_PATH` with any SQLite client, and start it again. (Expired sessions are also pruned on each new sign-in.) |
| A seeded password is lost, or no admin can sign in | There is no reset screen yet. If the password was set with `SEED_*_PASSWORD`, it is in `.env`. Otherwise, see below. |
| Database file damaged or deleted | Restore the latest backup (section 7). Without a backup, run `npm run seed` for a fresh database and re-import exported policies. |
| `npm install` fails | Check `node --version` is 20 or newer, then delete `node_modules` and run `npm ci`. |
| `.env` lost | Copy `.env.example` to `.env` and set the values again. Existing accounts keep their passwords. |
| A secret was committed by mistake | Remove it from the repository history and treat it as exposed. For seeded passwords, follow "Lost password" below with new `SEED_*_PASSWORD` values. |

### Lost password

Passwords are one-way hashes and the seed script skips accounts that already exist, so re-seeding alone does not
reset a password. Take a backup first (section 7), then:

1. **Keep the data (works if that account never saved a policy, version or result).** Stop the server, delete the
   account (`DELETE FROM users WHERE username='admin';`), optionally set its `SEED_*_PASSWORD`, and run
   `npm run seed` to recreate it. Its sessions are removed with it; its audit rows stay (append-only) and keep the
   actor name. If the delete fails with `FOREIGN KEY constraint failed`, the account owns stored work: use option 2.
   Run the delete with foreign keys on (`PRAGMA foreign_keys = ON;` in the `sqlite3` shell), so it cannot leave
   rows pointing at a missing user.
2. **Start fresh.** Stop the server, move the database file aside (keep it as a record), set the
   `SEED_*_PASSWORD` values, and run `npm run seed` for a new database. Import policies from earlier JSON exports
   if needed.

## 9. Health and restart

- Liveness: `GET /api/health` returns `{ "status": "ok" }` (no sign-in needed).
- Start (single port): `npm run build && npm start -w server`, then open <http://127.0.0.1:4000>.
- Start (development, two ports): `npm run dev`.

The server keeps no state outside the SQLite file, so restarting it is safe at any time and loses nothing already
saved.

## 10. Security checklist before a demo

- `npm test` and `npm run typecheck` pass.
- `.env` exists, is not committed, and the seeded passwords are not the examples from the docs.
- The server is reached only on `127.0.0.1` or `localhost`.
- Sample data only: private (RFC 1918) and documentation addresses, no real company rules.
- After the demo, keep or delete the database deliberately; it contains the audit log of the session.
