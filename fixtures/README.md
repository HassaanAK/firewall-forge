# Test fixtures

Safe, synthetic inputs only — no real company networks or addresses.

| File | Purpose |
|---|---|
| `sample-policy.json` | "Normal" policy. Should analyze with no critical findings. |
| `flawed-policy.json` | Seeded mistakes: shadowed rule (f2), redundant rule (f3), RDP exposed (f4), allow-all (f5), default allow. |
| `labelled/` | 18 small policies with hand-written expected findings, used to measure false positives, false negatives and coverage. See [labelled/README.md](labelled/README.md). |

Add new fixtures here and reference them from `server/tests/`.
