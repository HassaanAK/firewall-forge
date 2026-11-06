# Labelled policy set

Small, synthetic policies, each with a hand-written answer key. They are used to
measure the engine: true positives, false positives, false negatives and coverage
for each finding code. Only private (RFC 1918) and documentation (RFC 5737)
addresses are used.

Run it with `npm test` (in `server/`). The test is `server/tests/labelled-set.test.ts`.
It prints a table per finding code and lists every mismatch.

## File format

```json
{
  "id": "L06",
  "title": "Allow hidden by two denies together",
  "purpose": "Why this case exists",
  "policy": { "name": "...", "defaultAction": "deny", "rules": [ ... ] },
  "expected": [
    { "finding": "SHADOWED:r3", "reason": "Why this finding is correct" }
  ]
}
```

`finding` is `CODE:ruleId`. A conflict concerns a pair of rules, so it is written
`CONFLICT:laterRule<earlierRule`. `DEFAULT_ALLOW` uses rule id `*`.
`expected: []` means the policy must produce no findings at all.

Labels are counted once per (code, rule). For example, a rule exposing both SSH
and Telnet is one `SENSITIVE_PORT_EXPOSED` label.

## What each code means (the labelling rules)

Labels come from these definitions, not from the engine's output.

**Order-dependent findings.** These are about which rule is the first match for
each packet. Disabled rules do not exist for this purpose.

| Code | Correct when |
|---|---|
| `SHADOWED` | No packet has rule B as its first match, and at least one packet B would match is decided by an earlier rule with the opposite action. |
| `REDUNDANT` | No packet has rule B as its first match, and every earlier rule that takes B's packets has B's action. |
| `CONFLICT` B<A | B is reachable, A is earlier with the opposite action, and some packet matched by both has A as its first match. |

The test re-derives these three from scratch. It runs the packet simulator over
one representative packet for every distinct region between rule boundaries,
which covers every possible packet. If a hand-written label disagrees, that test
fails. A wrong label cannot quietly skew the numbers.

**Least-privilege hints.** These apply only to enabled allow rules, using the
default thresholds (`broadPrefix` 16, `widePortCount` 100).

| Code | Correct when |
|---|---|
| `DEFAULT_ALLOW` | The policy's default action is allow. |
| `ALLOW_ALL` | Any source, any destination, and every port (TCP, UDP or any protocol). It replaces the other hints for that rule. ICMP has no ports, so allow-all ICMP is `BROAD_NETWORK` instead. |
| `BROAD_NETWORK` | Source or destination prefix is shorter than /16 (`any` counts as /0). |
| `WIDE_PORT_RANGE` | A TCP, UDP or any-protocol rule opens more than 100 ports. |
| `SENSITIVE_PORT_EXPOSED` | Source is shorter than /16, and the ports include SSH 22, Telnet 23, SMB 445, MySQL 3306 or PostgreSQL 5432 over TCP, or RDP 3389 over TCP or UDP. |

Design decision: hints describe what a rule *permits*, even when the rule is
currently unreachable, because moving one rule would make it live (see L15).

## Cases

| Id | What it tests |
|---|---|
| L01 | Clean policy: no findings |
| L02 | Empty policy, default allow |
| L03 | Empty policy, default deny: no findings |
| L04 | Shadowed by one broader rule |
| L05 | Redundant deny |
| L06 | Shadowed by two rules together (union) |
| L07 | Redundant via a split port range (union) |
| L08 | Union near miss: a gap leaves the rule reachable |
| L09 | Basic partial-overlap conflict |
| L10 | Overlap already taken by an earlier rule: no conflict |
| L11 | Disabled rules have no effect |
| L12 | Hint thresholds: exactly at and just past /16 and 100 ports |
| L13 | Allow-all written as `0.0.0.0/0` and `1-65535`; ICMP |
| L14 | Sensitive ports, protocol-specific services |
| L15 | Unreachable allow still gets hints |
| L16 | Union of an allow and a deny |
| L17 | TCP + UDP + ICMP cover an any-protocol rule |
| L18 | Realistic DMZ policy with three seeded mistakes |

## Adding a case

1. Copy a file, give it the next id, and keep the policy small: 2 to 7 rules.
2. Write each label from the definitions above, with a reason. Don't run the engine first.
3. Run the tests. If the oracle test fails, the label is wrong. If only the
   scoring test fails, the engine may be wrong. Note it and decide which.
