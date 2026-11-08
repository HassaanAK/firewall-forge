# Architecture

## Layers

| # | Layer | Location | Responsibility |
|---|---|---|---|
| 1 | Browser interface | `client/` | Input forms, explainable results, history, filters. No security decisions. |
| 2 | API / service | `server/src/api/` | Sessions, role checks, CSRF, rate limiting, input size/type limits, stable error codes. |
| 3 | Security engine | `server/src/engine/` | Validation, shadow/conflict detection, hints, simulation, diff, export. Pure functions. |
| 3a | Report renderer | `server/src/report/` | Sanitized, self-contained HTML report of one version (escaped text, CSP, no personal data). Pure function. |
| 4 | Repository | `server/src/repo/` | SQLite with parameterized queries; versioned policies; stored results; append-only audit. |
| 5 | Test fixtures | `fixtures/` | Safe synthetic policies, including one with seeded mistakes. |

## Data flow and trust boundaries

```mermaid
flowchart LR
  subgraph Untrusted["Untrusted: user's browser"]
    U[Operator / Viewer / Admin]
    UI[React UI]
  end
  subgraph Server["Trusted: local Node.js process"]
    MW["API layer<br/>helmet · JSON-only · size cap<br/>session · CSRF · role check · rate limit"]
    ENG["Security engine<br/>validate → analyze → simulate → diff → export"]
    REPO[Repository]
  end
  subgraph Disk["Trusted: local disk"]
    DB[(SQLite<br/>users · sessions · policy_versions<br/>results · settings)]
    AUD[(audit_events<br/>append-only triggers)]
  end
  U --> UI
  UI -- "TB1: HTTP + httpOnly cookie + X-CSRF-Token" --> MW
  MW -- "validated input only" --> ENG
  ENG --> MW
  MW --> REPO
  REPO -- "TB2: parameterized SQL" --> DB
  REPO --> AUD
  MW -- "export file + SHA-256" --> UI
```

- **TB1 (browser → API):** everything crossing it is untrusted. The API validates type, size, structure and fields before any engine call.
- **TB2 (process → disk):** only the repository touches SQLite, always with prepared statements. Passwords are scrypt hashes; session tokens are stored as SHA-256 hashes.

## Workflow sequence

1. **Rule editor (FR-1)** — `normalizePolicy()` rejects bad input and canonicalizes CIDRs.
2. **Shadow/conflict (FR-2)** — union coverage (box subtraction over protocol × src × dst × port, `engine/coverage.ts`) finds rules hidden by one or several earlier rules; findings carry every rule that takes part of the hidden rule's traffic (`relatedRuleIds`). A conflict is reported only where the earlier rule actually decides shared traffic.
3. **Least-privilege hints (FR-3)** — thresholds read from `settings` and stored with each result.
4. **Packet simulator (FR-4)** — first-match with per-rule trace.
5. **Version comparison (FR-5)** — added / removed / modified / moved by rule id.
6. **Policy export (FR-6)** — JSON or iptables-style text, SHA-256 in header and audit log. The sanitized HTML report (`report/report.ts`) bundles the final decision, explanation and evidence: a fresh analysis with its engine version and thresholds, the rules, recent simulations and the version history, without usernames or user IPs.

Each analysis/simulation is saved in `results` with the engine version and inputs so the decision can be reproduced.

## Data model

See the `SCHEMA` string in `server/src/repo/db.ts` (single source of truth).
