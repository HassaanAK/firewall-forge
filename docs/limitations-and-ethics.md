# Limitations and ethics statement

Firewall Forge is a course project (Class 1, Group 14). It analyses firewall
policies offline: it reads a list of rules and reports mistakes and decisions.
It never sends packets, scans networks or connects to firewall devices. This
statement says what the system does not do, how far its test results can be
trusted, and how it should and should not be used. Each claim links to the code,
test or document that supports it.

## 1. What the engine does not model

The engine uses a simple, vendor-neutral model: one ordered rule list, first
match wins, then a default action ([simulate.ts](../server/src/engine/simulate.ts)).
Real firewalls do more, and none of the following is analysed:

- **IPv4 only.** The parser accepts dotted-quad IPv4 addresses and CIDRs only, so IPv6 input is rejected ([ip.ts](../server/src/engine/ip.ts); IPv4 edge cases in tests T4.1–T4.6).
- **No connection state.** Each packet is judged on its own: no "established"
  traffic, no return traffic, no connection tracking.
- **No NAT, zones, interfaces or traffic direction.** A packet is only
  protocol, source address, destination address and destination port
  (`Packet` in [types.ts](../server/src/engine/types.ts)).
- **No source ports, ICMP types, time-based rules or application-layer
  matching.** Protocols are limited to TCP, UDP, ICMP and "any"
  ([validate.ts](../server/src/engine/validate.ts)).
- **One rule table.** Chains, jumps, multiple tables and vendor features such as
  object groups are out of scope.

A policy that is correct in Firewall Forge can still behave differently on a
real device. Treat the results as a review of rule logic, not a guarantee of
how a specific product will act.

## 2. Limits of the individual features

| Feature | Limitation | Evidence |
|---|---|---|
| Shadow and conflict detection (FR-2) | Exact within the model above. A shared work budget keeps hostile policies fast. When it runs out, an unfinished union check is reported as `UNION_CHECK_LIMIT` (info), and an unfinished conflict check falls back to plain overlap. The engine may then warn too much, but it does not stay silent. | [coverage.ts](../server/src/engine/coverage.ts); tests T3.11, T2.5 in [union-shadow.test.ts](../server/tests/union-shadow.test.ts) |
| Least-privilege hints (FR-3) | Heuristics, not proof of least privilege. They use two thresholds (source or destination wider than /16, more than 100 ports), which an admin can change, and a fixed list of six sensitive services (SSH, Telnet, SMB, MySQL, RDP, PostgreSQL). A rule exposing another sensitive service, or exposing one to a /16 or narrower source, gets no hint. | [hints.ts](../server/src/engine/hints.ts); [labelled set L12, L14](../fixtures/labelled/) |
| Hints on unreachable rules | By design, hints also appear on rules that are currently shadowed, because moving one rule would make them live. Some users may see this as noise. | [L15](../fixtures/labelled/L15-shadowed-allow-still-hinted.json) |
| Version comparison (FR-5) | Rules are matched by id. Changing a rule's id shows up as one rule removed and another added, not as an edit. | [diff.ts](../server/src/engine/diff.ts); test T5.3 |
| Export (FR-6) | The JSON export is the reference format. The iptables-style text is illustrative: it has not been loaded onto a real device and must not be deployed as is. | [export.ts](../server/src/engine/export.ts) |
| Input size | At most 500 rules per policy and 256 KB per request. | [validate.ts](../server/src/engine/validate.ts); [config.ts](../server/src/config.ts); api test "T-final: oversized input is rejected" |

## 3. How far the test results can be trusted

The engine scores 0 false positives and 0 false negatives on the labelled
policy set, for all eight finding codes
([labelled-set.test.ts](../server/tests/labelled-set.test.ts)). That result has limits:

- **The set is small and synthetic.** It has 18 policies with 36 expected
  findings, built to cover each finding code and its edge cases. It does not
  represent real enterprise policies, which are larger and messier. Zero errors
  on this set does not mean zero errors in general.
- **The same team member built the engine and wrote the labels.** This risks
  shared blind spots. Two checks reduce it. First, every shadow, redundancy and
  conflict label is re-derived by a brute-force oracle that runs the packet
  simulator over every distinct packet class
  ([helpers/oracle.ts](../server/tests/helpers/oracle.ts)). A wrong label fails
  a test. Second, each hint label is written from a published definition
  ([fixtures/labelled/README.md](../fixtures/labelled/README.md)), not copied
  from the engine's output.
- **The oracle is not fully independent.** It shares the address parser and the
  first-match rule with the engine. It checks the coverage algorithm, not the
  parsing. Parsing is tested separately (T4).
- **The random tests use small address spaces.** Tests T3.12 and T3.13 compare
  the engine with the oracle on 400 random policies, kept small so overlaps are
  common. They give strong evidence for the algorithm, not for every possible
  policy shape.
- **Timing figures come from one laptop.** On the machine named in the header
  of [evidence/measurements.md](evidence/measurements.md), analysing a 500-rule
  policy has a p95 of 15.0 ms (realistic) and 11.4 ms (hostile) against a 5 s
  budget, and a single packet decision a p95 of 1.5 ms against a 5 ms budget
  ([measurements.md §3](evidence/measurements.md)). Other machines will differ,
  and the figures say nothing about how the engine would scale past the 500-rule
  input cap.

## 4. Security limits of the application

These are carried over from the [threat model](threat-model.md) residual risks:

- **Local use only.** The API listens on 127.0.0.1
  ([index.ts](../server/src/index.ts)). It is not hardened for a network or
  production deployment. The session cookie is only marked `Secure` when
  `NODE_ENV=production`.
- **No encryption at rest.** The SQLite file stores password hashes and hashed
  session tokens, but rule data and audit records are readable by anyone who
  can copy the file (threat 11).
- **Rate limits reset on restart** because they are kept in memory (threat 13).
- **The audit table can grow.** Unauthenticated requests are logged, so anyone
  who can reach the local port can add rows.
- **Development dependencies have known vulnerabilities.** On 6 November 2026,
  `npm audit` reported 6 issues (2 critical, 1 high, 3 moderate). All of them
  are in the test runner (vitest 2.1.9) and the Vite dev server, which do not
  run when the app is used. The fix is a major vitest upgrade. *Status: open,
  for the team to decide.*

## 5. Ethics

**Synthetic data only.** All fixtures use private (RFC 1918) and documentation
(RFC 5737) addresses. No real organisation's network, rules or traffic were
used to build or test the system ([fixtures/README.md](../fixtures/README.md)).

**Dual use.** A tool that finds gaps in a firewall policy could help someone
look for gaps in a policy they should not have. Firewall Forge limits this risk
by design:
- It analyses only policies that a signed-in user types in or uploads.
- It never probes, scans or sends traffic to any network; the packet simulator
  is pure calculation.
- Every analysis, simulation and export is recorded in an append-only audit log
  with the user who ran it ([policies.ts](../server/src/api/routes/policies.ts); threat 8).

It should only be used on policies the user is authorised to review.

**Advice, not authority.** Findings are recommendations for a person to review.
Clean results can give false confidence, especially given the modelling limits
in section 1. Any change to a real firewall should go through the owner's
normal review and testing, not straight from an export.

**Privacy in logs.** The audit log records usernames, IP addresses, actions and
outcomes, because accountability needs them. It never records passwords,
tokens or the values of rejected input (threats 8 and 9). The log is
append-only by design, so entries cannot be deleted on request. That is
acceptable for a local course project with test accounts. A real deployment
would need a retention policy.

**Accountability for decisions.** Every result stores the engine version,
thresholds and rule ids it was based on
([architecture.md](architecture.md)), so a reviewer can reproduce why the
system said what it did.

## 6. Responsible use

- Use Firewall Forge only on policies you own or are authorised to review.
- Do not point it at, or use its exports against, any real network or device
  without the owner's permission.
- Treat findings as advice, and test any real change before applying it.
- Report a wrong finding by adding it as a case in
  [fixtures/labelled/](../fixtures/labelled/), so it becomes a regression test.
