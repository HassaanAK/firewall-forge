# Team workflow

## Ownership

| Member | Area | Main folders |
|---|---|---|
| A | Backend, data, authentication | `server/src/api/`, `server/src/repo/` |
| B | Security engine, evaluation fixtures | `server/src/engine/`, `fixtures/`, `server/tests/engine.test.ts` |
| C | Frontend, reporting, integration | `client/`, `server/src/report/` |
| D (if 4 people) | Automation, security testing, packaging, QA | `.github/`, `server/tests/api.test.ts`, docs |

Everyone should be able to explain the whole system in the demo.

## Branches and pull requests

1. `main` is always runnable. Never push to it directly.
2. Create a branch per task: `git checkout -b feat/table-rule-editor` (prefixes: `feat/`, `fix/`, `docs/`, `test/`).
3. Commit small, clear messages: `engine: detect union shadowing`.
4. Push and open a PR. CI must pass (tests + typecheck) and one teammate reviews.
5. Squash-merge, delete the branch, `git pull` on `main`.

## Rules of thumb

- Security logic goes in `server/src/engine/` (pure functions) — never only in React.
- Every new engine feature gets a test named after its case id (e.g. `T3.4 ...`).
- New finding codes need: severity, rule id, evidence message, recommendation.
- Never commit `.env`, `data/*.db`, real IPs from a workplace, or passwords.

## Five-week plan

| Week | Focus |
|---|---|
| W1 | Requirements, threat model, wireframes, architecture, test data |
| W2 | Data model, auth, API skeleton, one end-to-end slice ← *template starts here* |
| W3 | Engine features, dashboard, audit trail |
| W4 | Integration, adversarial tests, measurement, accessibility, hardening |
| W5 | Fixes, evaluation, docs, packaging, demo rehearsal |
