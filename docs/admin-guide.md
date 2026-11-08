# Administrator guide & recovery steps

Operational guide for whoever runs a Firewall Forge instance. Every behaviour
below is enforced in code; file references point at the source of truth.

Firewall Forge is a **single Node process over a local SQLite file** — there is
no cloud service, no external API and no AI component. "Operating" it means
managing users, thresholds, the audit trail, and backups of one database file.

## 1. Roles & permissions

Three roles, in a strict hierarchy `admin ⊃ operator ⊃ viewer`
(`server/src/api/middleware.ts`, `RANK`). Every check runs on the **server**;
the UI only hides buttons it knows will be refused.

| Role | Can do |
|---|---|
| **viewer** | read policies, versions, history, diffs, stored evidence |
| **operator** | everything a viewer can, plus create/edit policies, analyze, simulate, export, and generate reports |
| **admin** | everything an operator can, plus read the audit log, list users, and change analysis thresholds |

A denied request is logged as `authz.deny` with the actor and the route, never
the protected record itself.

## 2. First run — seeding the first admin

```bash
npm install
cp .env.example .env     # Windows: copy .env.example .env
npm run seed             # creates admin / operator / viewer
npm run dev              # or: npm run build && npm start -w server  (single port :4000)
```

`npm run seed` (`server/src/repo/seed.ts`):

- Creates the three users **only if they do not already exist** — re-running is
  safe and will not overwrite anyone.
- Uses the passwords in `SEED_ADMIN_PASSWORD` / `SEED_OPERATOR_PASSWORD` /
  `SEED_VIEWER_PASSWORD` if set in `.env`; otherwise it generates a random
  password per user and **prints it once**.
- Loads the two sample fixtures the first time only.

Passwords are stored as **scrypt** hashes (`server/src/repo/password.ts`,
N=16384). They cannot be recovered — **save any generated password immediately**.

## 3. Configuration

All configuration is environment variables read at startup (`server/src/config.ts`).
Put them in `.env` in the repo root. **Never commit `.env`.**

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `4000` | HTTP port |
| `DB_PATH` | `data/firewall-forge.db` | SQLite file location (relative to repo root) |
| `SESSION_TTL_MINUTES` | `60` | Session / cookie lifetime |
| `MAX_BODY_KB` | `256` | Max request body; larger → `413 PAYLOAD_TOO_LARGE` |
| `SENSITIVE_ACTIONS_PER_MINUTE` | `60` | Per-user limit on write/analyze/simulate/export/report/settings |
| `NODE_ENV` | — | `production` makes the session cookie `Secure` (HTTPS only) |
| `SEED_*_PASSWORD` | — | Optional fixed passwords for the seeded users |

Secrets (the DB file, any fixed seed passwords) live server-side only. Nothing
secret is ever sent to the browser or written to the repo.

## 4. Daily administration

Sign in as the admin and open **"Admin & audit"** in the top bar
(`client/src/pages/AdminPage.tsx`).

### Change least-privilege thresholds
The screen exposes the two thresholds that drive least-privilege hints:
- *Broad network* — allow rules with a prefix shorter than this are flagged.
- *Wide port range* — allow rules opening more than this many ports are flagged.

Saving asks for confirmation (it affects **every future analysis**) and is
recorded in the audit log as `config.change` with the full before/after values
(`server/src/api/routes/admin.ts`). Each stored analysis keeps the thresholds it
was run with, so old results stay reproducible.

### Read the audit log
The same screen lists audit events newest-first and can filter by outcome
(`success` / `failure` / `denied`). Over the API:
`GET /api/admin/audit?action=&outcome=&limit=` (max 500).

Key actions you will see:

| Action | Meaning |
|---|---|
| `auth.login` / `auth.logout` | sign-in (success/failure/denied) and sign-out |
| `authz.deny` | a role was too low for a route |
| `csrf.reject` | a state-changing request had a missing/invalid CSRF token |
| `rate_limit` | a user hit the sensitive-action limit (logged once per window) |
| `request.rejected` / `request.error` | input failed validation / an unexpected error (correlation `ref` only) |
| `policy.create` · `policy.version.create` · `policy.analyze` · `policy.simulate` · `policy.export` · `policy.report` | policy workflow, with version and content hashes |
| `config.change` | thresholds changed (before/after) |
| `user.create` | a user was created (e.g. via seed) |

The audit trail is **append-only at the database level**: triggers abort any
`UPDATE` or `DELETE` on `audit_events` (`server/src/repo/db.ts`). Details are
redacted of anything matching `password|token|secret|cookie|authorization`
before storage (`server/src/repo/audit.ts`), so passwords never land in the log.

## 5. Security behaviours to know

- **Sessions**: an `httpOnly`, `sameSite=strict` cookie (and `Secure` when
  `NODE_ENV=production`). The raw token is **never stored** — only its SHA-256
  (`server/src/repo/users.ts`). State-changing requests must echo the
  per-session CSRF token in the `x-csrf-token` header.
- **Rate limits**: sensitive actions are capped per user per minute
  (`SENSITIVE_ACTIONS_PER_MINUTE`); login is capped at **10 attempts / 15 min
  per IP** (`server/src/api/routes/auth.ts`). Only the first denial in a window
  is logged, so a flood cannot also flood the audit log.
- **Safe errors**: clients always receive `{ error: { code, message } }` with a
  stable code — never a stack trace. Unexpected errors expose only a short
  correlation `ref` that also appears in the server console.

## 6. Backup & recovery

### What to back up
Everything lives in the SQLite database at `DB_PATH`. Because the database runs
in **WAL mode**, back up all three files together:

```
data/firewall-forge.db
data/firewall-forge.db-wal
data/firewall-forge.db-shm
```

For a guaranteed-consistent copy, **stop the server first**, then copy the
files. Store the backup somewhere access-controlled — it contains password
hashes and the full audit trail.

### Recovery after a crash or restart
No special action is needed. WAL replays automatically on the next open, and
**data and sessions survive a restart** — verified by the automated test
*"T-final: recovery after restart"* in `server/tests/api.test.ts`. To restore
from a backup: stop the server, replace the three files with the backed-up set,
and start it again.

### Force everyone to re-authenticate
If you suspect a stolen session, clear the session table and restart:

```sql
DELETE FROM sessions;   -- run against DB_PATH with any SQLite client
```

Every user is then required to sign in again. (Expired sessions are also pruned
automatically on each new login.)

### Lost passwords / lost the only admin
Passwords are one-way scrypt hashes and cannot be read back, and the seed script
**skips users that already exist**, so re-seeding will not reset a known user.

- **There is currently no password-reset or user-management screen** (it is on
  the roadmap), so resetting an existing user's password requires database
  access to replace their `password_hash`.
- To recover when no admin is usable: stop the server, delete that user row
  (`DELETE FROM users WHERE username='admin';`) and re-run `npm run seed` to
  recreate it with a fresh printed password. Deleting a user cascades to their
  sessions; their historical audit rows remain (append-only) and keep the actor
  name for the record.

## 7. Health & restart

- Liveness: `GET /api/health` → `{ "status": "ok" }` (no auth).
- Start (production, single port): `npm run build && npm start -w server`, then
  open `http://127.0.0.1:4000`.
- Start (development, two ports): `npm run dev`.

The server is stateless apart from the SQLite file, so restarting it is safe at
any time and loses nothing already committed.
