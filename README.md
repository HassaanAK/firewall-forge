# Firewall Forge: Policy Builder and Packet Simulator

Vendor-neutral firewall rule designer that detects policy mistakes and simulates packet decisions.
Class 1 · Group 14 · Infrastructure and Software-Defined Security.

> **Status:** starter template. The security engine, API, auth, audit trail and a basic UI work end-to-end;
> see [Roadmap](#roadmap) for what's left.

## Quick start

Requires **Node.js 20+** and Git. Works on Windows, macOS and Linux from VS Code.

```bash
git clone https://github.com/HassaanAK/firewall-forge.git
cd firewall-forge
npm ci                      # exact install from package-lock.json
cp .env.example .env        # Windows PowerShell: copy .env.example .env
npm run seed                # creates admin / operator / viewer and prints their passwords
npm run dev                 # API on :4000, UI on http://localhost:5173
```

Run tests: `npm test` (server + client) · Type-check: `npm run typecheck` · Single-port build: `npm run build && npm start -w server` → http://127.0.0.1:4000

Measurements for the report: `npm run coverage` then `npm run measure` → writes `docs/evidence/measurements.md`
(coverage, false positives/negatives, decision latency). See [Test plan](docs/test-plan.md) for the results log.

### Installing on a clean laptop (checked by Member D)

1. Install **Node.js 20 LTS or newer** (22 recommended) from nodejs.org and **Git**. Restart VS Code afterwards so it sees `node`.
2. Use `npm ci` instead of `npm install` for an exact install from `package-lock.json`.
3. `better-sqlite3` downloads a prebuilt binary. If that fails (no internet, very new Node), install the
   "Desktop development with C++" workload from Visual Studio Build Tools on Windows, or `xcode-select --install` on macOS, then run `npm ci` again.
4. PowerShell says *running scripts is disabled*: run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or use the Command Prompt terminal in VS Code.
5. Port 4000 or 5173 in use: set `PORT=` in `.env`, or close the other program.
6. Lost the seeded passwords: delete `data/firewall-forge.db` and run `npm run seed` again (this deletes all saved policies).

## Functional requirements → code

| FR | Feature | Engine | API |
|---|---|---|---|
| FR-1 | Rule editor (validation + normalization) | `server/src/engine/validate.ts` | `POST /api/policies`, `POST /api/policies/:id/versions` |
| FR-2 | Shadow / conflict detection | `server/src/engine/shadow.ts` | `POST /api/policies/:id/analyze` |
| FR-3 | Least-privilege hints | `server/src/engine/hints.ts` | `POST /api/policies/:id/analyze` |
| FR-4 | Packet simulator (first match + trace) | `server/src/engine/simulate.ts` | `POST /api/policies/:id/simulate` |
| FR-5 | Version comparison | `server/src/engine/diff.ts` | `GET /api/policies/:id/diff?from=&to=` |
| FR-6 | Policy export (JSON, iptables-style, SHA-256) and sanitized report (in-app JSON, JSON or HTML download) | `server/src/engine/export.ts`, `server/src/engine/report.ts` (JSON), `server/src/report/report.ts` (HTML) | `GET /api/policies/:id/export?format=`, `GET /api/policies/:id/report?format=` |

## Repository layout

```
firewall-forge/
├── client/                 # (1) React UI: validated input, explainable output
├── server/
│   ├── src/api/            # (2) routes, auth, authorization, CSRF, safe errors
│   ├── src/engine/         # (3) security engine: pure, independently testable functions
│   ├── src/report/         # sanitized HTML report renderer (pure function; JSON report is engine/report.ts)
│   ├── src/repo/           # (4) SQLite repository + append-only audit log
│   ├── scripts/measure.ts  # coverage, false positives/negatives and latency → docs/evidence/
│   └── tests/              # engine (T1-T5), API (T-final), adversarial (ADV-*), worked example (W*) and report tests
├── fixtures/               # (5) safe sample inputs, incl. seeded-mistake policy
├── docs/                   # architecture, threat model, test plan, API, guides
└── .github/                # CI workflow, PR and issue templates
```

## Roles

| Role | Can |
|---|---|
| viewer | read policies, versions, history, diffs |
| operator | + create/edit policies, analyze, simulate, export |
| admin | + audit log, users, analysis thresholds |

All checks are enforced on the server (`server/src/api/middleware.ts`); the UI only hides buttons.

## Policy format

```json
{
  "name": "Office edge",
  "defaultAction": "deny",
  "rules": [
    { "id": "r1", "name": "Admin SSH", "action": "allow", "protocol": "tcp",
      "src": "10.10.0.0/24", "dst": "10.20.0.10", "dstPorts": { "from": 22, "to": 22 }, "enabled": true }
  ]
}
```

`src`/`dst` accept `any`, a single IPv4 address, or CIDR (host bits must be zero). `dstPorts` is `null` for any port and is only allowed for `tcp`/`udp`.

## Documentation

- [User guide](docs/user-guide.md): roles, the editor-to-report workflow, finding codes, a 10-minute walkthrough
- [Administrator guide](docs/admin-guide.md): setup, configuration, thresholds, audit log, backups, recovery and health checks
- [Architecture & data flow](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Test plan and results log](docs/test-plan.md)
- [Measurements and evidence](docs/evidence/README.md)
- [Final report](docs/final-report.md)
- [API reference](docs/api.md)
- [Auth & audit review](docs/auth-audit-review.md)
- [Limitations and ethics statement](docs/limitations-and-ethics.md)
- [Contributing / team workflow](CONTRIBUTING.md)

## Roadmap

- [x] Table-based rule editor (replace JSON textarea), JSON tab and .json import (Member C)
- [x] Union-based shadow detection (rule covered by several earlier rules together) (Member B)
- [x] Measurement script: coverage, false positives/negatives, decision latency (Members B/D) (`npm run measure`)
- [ ] User management UI for admins (Member A)
- [x] Sanitized HTML report export (print to PDF from the browser) (Member C)
- [x] User guide, admin guide, limitations & ethics statement (everyone)
