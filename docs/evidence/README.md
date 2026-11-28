# Evidence

Every claim in the final report links to something in this folder, a test, or a document.
Owner: Member D. Regenerate before the final hand-in so dates and machine details are current.

| File | What it shows | How to regenerate |
|---|---|---|
| `test-run.txt` | Full output of every automated test (server + client), with case ids | Windows PowerShell: `$env:NO_COLOR="1"; cmd /c "npm test > docs\evidence\test-run.txt 2>&1"; Remove-Item Env:NO_COLOR` · macOS/Linux: `NO_COLOR=1 npm test > docs/evidence/test-run.txt 2>&1` |
| `measurements.md` / `measurements.json` | Coverage, false positives/negatives (labelled set + oracle), decision latency | `npm run coverage` then `npm run measure` |
| `screenshots/` | The worked example in the UI (list below) | by hand, see below |

## Screenshot checklist (Day 4)

Save as PNG in `docs/evidence/screenshots/` with these names. They follow the worked example in
[user guide §4](../user-guide.md#4-example-walkthrough-about-10-minutes), and `worked-example.test.ts` (W1–W11)
checks the same results automatically.

| Id | File name | Signed in as | What must be visible |
|---|---|---|---|
| S1 | `S1-analyze-v1.png` | operator | Office edge v1 analysed: *Review recommended*, 2 medium, `CONFLICT` on r4 |
| S2 | `S2-simulate-v1-allow.png` | operator | `tcp 192.168.50.7 → 10.20.0.5:443` → **ALLOW** by r2, with trace |
| S3 | `S3-editor-v2.png` | operator | Table editor with r4 moved above r2, comment "guest block first" |
| S4 | `S4-simulate-v2-deny.png` | operator | Same packet on v2 → **DENY** by r4 |
| S5 | `S5-diff.png` | operator | Version comparison v1 → v2: r4 moved, nothing modified |
| S6 | `S6-history-compare.png` | operator | Two simulations compared: ALLOW → DENY, r2 → r4 |
| S7 | `S7-flawed-high-filter.png` | operator | Flawed policy: *Action needed*, 1 critical / 3 high, **high** filter on |
| S8 | `S8-report-html.png` | operator | Downloaded HTML report open in the browser |
| S9 | `S9-admin-audit.png` | admin | Audit log row `policy.report` with the report's SHA-256 (the `config.change` before/after row is checked by `worked-example.test.ts` W9) |
| S10 | `S10-viewer.png` | viewer | Read-only view: no edit/analyze buttons |
| S11 | `S11-tests-pass.png` | — | VS Code terminal after `npm test`: all test files passed |
| S12 | `S12-measure.png` | — | VS Code terminal after `npm run measure`: `Checks` line all `true` |
| S13 | `S13-phone-width.png` | operator | Browser dev tools at 375 px wide: rules shown as cards, no sideways scroll |

On Windows, **Win + Shift + S** takes a screenshot of part of the screen; on macOS, **Cmd + Shift + 4**.
