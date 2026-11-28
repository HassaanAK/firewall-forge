# User guide

This guide is for **operators** (who edit, analyze, simulate and export policies) and **viewers** (who read them).
Administrators should also read the [admin guide](admin-guide.md).

Firewall Forge checks a firewall policy for mistakes and shows how it would treat a packet. It never connects to a
network or a real firewall: every result is calculated from the rules you enter. See
[limitations and ethics](limitations-and-ethics.md) for what the model does not cover.

## 1. Roles

| You can… | viewer | operator | admin |
|---|:-:|:-:|:-:|
| Read policies, versions, analysis status, history and diffs | ✅ | ✅ | ✅ |
| Create and edit policies, import files | | ✅ | ✅ |
| Run analyses and simulations | | ✅ | ✅ |
| Export policies and download reports | | ✅ | ✅ |
| Change analysis thresholds, read the audit log | | | ✅ |

The server checks every request. Buttons you cannot use are hidden, but even a hand-made request is refused
with a generic "You do not have permission" message, and the attempt is logged.

## 2. Signing in and out

Open the address your administrator gives you (by default <http://localhost:5173> in development, or
<http://127.0.0.1:4000> for the single-port build) and sign in.

- A session lasts 60 minutes by default. If an action fails with `UNAUTHENTICATED`, your session has expired:
  reload the page and sign in again.
- **Sign out** ends the session on the server, not just in the browser.
- After 10 sign-in attempts from one computer within 15 minutes, further attempts are refused until the
  15 minutes have passed.

## 3. The workflow

The **Policies** page follows the order in which a policy is checked. Pick a policy on the left, or choose
**+ New policy**.

### 3.1 Rule editor (FR-1)

Each row is one rule. **Order matters: rules are checked from the top, and the first rule that matches a packet
decides.** If no rule matches, the policy's **default action** applies (choose `deny`; the editor warns you if it
is `allow`).

| Column | What to enter |
|---|---|
| On | Untick to disable a rule without deleting it. Disabled rules are ignored. |
| ID | A short unique name, using letters, digits, `-` and `_` (e.g. `r7`, `web-in`). Findings and diffs refer to rules by ID. |
| Name | A readable description (up to 80 characters). |
| Action | `allow` or `deny`. |
| Protocol | `tcp`, `udp`, `icmp`, or `any`. |
| Source / Destination | `any`, one IPv4 address (`10.0.0.5`), or a network in CIDR form (`10.0.0.0/24`). The host part of a CIDR must be zero: write `10.0.0.0/24`, not `10.0.0.7/24`. New rows start empty so you choose deliberately. |
| Dst ports | Only for `tcp` and `udp`: one port (`443`), a range (`8000-8080`), or empty for any port. |
| Comment | Optional note (up to 300 characters). |

Use the row buttons to **move a rule up ↑ or down ↓**, **duplicate ⧉** it, or **delete ✕** it. All of them work
with the keyboard (Tab to the button, then Enter).

**Saving.** Type an optional change comment and choose **Save new version** (or **Create policy**). Nothing is
stored until you save. Every save creates a new numbered version, and older versions are kept, so saving is never
destructive. Saving an identical policy does not create a duplicate version.

**Validation.** The server checks everything you save. If something is wrong, the field turns red with the
reason underneath, and the message at the top names the rule, e.g. `Rule #2 (r2) · src — "10.0.0.300" has an
octet above 255`. A few problems are caught before sending (an unreadable port value or an empty address).

**Unsaved changes.** An *Unsaved changes* badge appears while you edit. You are asked before leaving a policy
with unsaved edits. Analysis, simulation, comparison and export always use the **saved** version shown in the
editor heading, never your unsaved edits.

**JSON tab.** Shows the same policy as JSON for copying or bulk edits. If the JSON contains something the table
cannot show (for example an unknown field), it stays in the JSON tab and tells you why; you can still save it and
the server will give the exact error.

**Import .json.** Loads a policy file (up to 256 KB) into the editor, including a JSON file exported from Firewall
Forge. Importing does not save anything: review the rules, then save. If a policy is open, saving creates a new
version of it; to import as a separate policy, choose **+ New policy** first.

**Other versions.** Use the version list in the editor heading to open an older version.

### 3.2 Shadow / conflict detection and least-privilege hints (FR-2, FR-3)

Choose **Analyze v*N***. The result shows:

- **Status**: *Completed*, plus a verdict from the severities found: **Action needed** (any critical or high),
  **Review recommended** (medium or low only) or **No issues found**.
- The policy version, engine version, the thresholds used, when it ran, who ran it and a result ID, so the result
  can be reproduced.
- One row per finding: severity, code, the rule involved (and related rules), the **evidence**, and the
  **recommended action**. Most severe first.

The newest analysis of the open version is shown automatically when you open a policy, so viewers can see the
current status without running anything.

**Filters.** Click severity chips to show only those severities (click again to remove), pick a finding code, or
search by rule ID or text. **Clear filters** resets them.

**Jump to a rule.** Click a rule ID in a finding (or in a simulation result) to scroll to that rule in the editor
and highlight it.

| Code | Severity | Meaning | Typical fix |
|---|---|---|---|
| `SHADOWED` | high | The rule can never match, because one or more rules above it take all of its traffic **with the opposite action**. Its intent is silently reversed. | Move it above the rule(s) listed, or narrow them. |
| `REDUNDANT` | low | The rule can never match, but the rules above already do the same thing. | Remove it, or move it up if it documents intent. |
| `CONFLICT` | medium | The rule partly overlaps an earlier rule with the opposite action; for the shared traffic the earlier rule wins. | Confirm the order is intended, or split the rules. |
| `UNION_CHECK_LIMIT` | info | A very large or complex policy hit the analysis work limit, so this rule was not fully checked. | Test the rule with the simulator, or simplify the rules above it. |
| `DEFAULT_ALLOW` | high | Traffic that matches no rule is allowed. | Set the default action to `deny`. |
| `ALLOW_ALL` | critical | An allow rule matches any source, any destination and any port. | Replace it with specific rules. |
| `BROAD_NETWORK` | medium | An allow rule uses a network wider than the admin's threshold (default /16). | Narrow source/destination to the hosts that need access. |
| `WIDE_PORT_RANGE` | medium | An allow rule opens more ports than the threshold (default 100). | List only the ports in use. |
| `SENSITIVE_PORT_EXPOSED` | high / medium | An allow rule exposes SSH, Telnet, SMB, MySQL, RDP or PostgreSQL to any source (high) or a wide source range (medium). | Restrict it to an admin network or VPN range. |

Hints are also shown on rules that are currently unreachable, because moving one rule could make them live.

### 3.3 Packet simulator (FR-4)

Enter a protocol, source address, destination address and (for tcp/udp) destination port, then choose
**Simulate**. You get the decision (**ALLOW** or **DENY**), which rule decided it (or the default action), and a
trace of every rule checked, with the reason each earlier rule did not match.

Addresses here must be single IPv4 addresses, not networks.

### 3.4 Version comparison (FR-5)

Once a policy has two versions, pick a *from* and *to* version and choose **Compare**. Rules are matched by ID
and shown as **added**, **removed**, **modified** (with each changed field) or **moved**. Changing a rule's ID
shows up as one rule removed and another added.

### 3.5 Export and report (FR-6)

| Button | You get |
|---|---|
| Export JSON | The policy in Firewall Forge's JSON format. It can be imported again. |
| Export iptables-style | An illustrative text rendering. It is **not** tested on real devices; review it before any use. |
| Preview report | The report's summary and findings (severity, rule, evidence and recommended action) shown in the page, without downloading anything. |
| Download report (HTML) | A sanitized report of the open version: analysis status and findings with evidence, the rules, up to 20 recent simulations of that version, version history, and how to reproduce the result. It contains no usernames or user IP addresses, loads nothing from the internet and runs no scripts. |

**PDF.** Open the downloaded report in a browser and use **Print → Save as PDF**.

**Checking a file.** After each download the page shows the file's SHA-256, which is also recorded in the audit
log. To check a file later:

- Windows (PowerShell): `Get-FileHash .\report.html -Algorithm SHA256`
- macOS: `shasum -a 256 report.html`
- Linux: `sha256sum report.html`

### 3.6 History and comparing results

The **History & result comparison** card lists the policy's stored analyses and simulations, newest first.

- **Filter** by kind (analyses or simulations) and by version.
- **View** opens a result with all of its evidence.
- Tick **two** results and choose **Compare selected** to see them side by side:
  - two **analyses**: which findings are **new**, **resolved** or **unchanged**, next to any change of policy
    version, engine version or threshold. This is how you show that an administrator's threshold change caused a
    different result;
  - two **simulations**: packet, version, decision and deciding rule, with changes marked (and a warning if the
    packets differ).

## 4. Example walkthrough (about 10 minutes)

This uses the two sample policies that `npm run seed` loads.

1. Sign in as **operator** and open **Office edge (sample)**. Choose **Analyze v1**. Status: *Completed — Review
   recommended*, with 2 medium findings and no critical ones: `BROAD_NETWORK` on r2 (any source) and `CONFLICT`
   on r4 (guest Wi-Fi block overlaps the web rule r2 above it).
2. Simulate `tcp 192.168.50.7 → 10.20.0.5 : 443`. Result: **ALLOW** by r2. That is what the conflict means: the
   guest block in r4 never applies to HTTPS, because r2 comes first.
3. In the editor, press ↑ on r4 twice so it sits above r2. Type "guest block first" in the **Change comment** box
   next to **Save new version** and save as v2. (Leave r4's own Comment column empty: editing it would make the
   comparison in step 5 show r4 as modified as well as moved.)
4. Run the same simulation again: **DENY** by r4. Choose **Analyze v2**: still 2 medium findings, but the
   `CONFLICT` is now reported on r2, and for guest traffic r4 wins. That is the intended order, so the finding
   can be accepted.
5. In **Version comparison**, compare v1 → v2: r4 moved from position 4 to 2, and r2 and r3 each moved down one
   place. No rule was modified.
6. In **History**, tick the two simulations and **Compare selected**: same packet, decision ALLOW → DENY, decided
   by r2 → r4.
7. Open **Flawed policy (seeded mistakes)** and analyze it: *Action needed*, 1 critical, 3 high, 4 medium,
   1 low. Click the **high** chip to show only high findings, then click `f2` in the `SHADOWED` row to jump to that
   rule.
8. Choose **Download report (HTML)**, open it and print it to PDF.
9. Sign in as **admin**, open **Admin & audit**, change the broad-network threshold, confirm, and see the
   `config.change` event (with before and after values) and the `policy.report` event (with the report's SHA-256).
10. Sign in as **operator**, analyze the same version again, and compare the two analyses in **History**: the
    threshold row is marked as changed.
11. Sign in as **viewer**: you can read everything, including the latest status, but there are no buttons to
    change or run anything. A hand-made request gets a generic denial, recorded as `authz.deny`.

## 5. Messages you may see

| Code | Meaning | What to do |
|---|---|---|
| `VALIDATION_FAILED` | Something you sent is not valid. The details name the field. | Fix the highlighted field and save again. |
| `CHECK_FIELDS` | The editor found a problem before sending (port value or empty address). | Fix the highlighted field. |
| `INVALID_JSON` | The JSON tab or imported file is not valid JSON. | Fix the JSON, or re-export the file. |
| `UNSUPPORTED_FILE` / `FILE_TOO_LARGE` | The imported file is not `.json`, or is over 256 KB. | Choose a smaller `.json` file. |
| `UNAUTHENTICATED` | You are not signed in, or the session expired. | Reload and sign in. |
| `FORBIDDEN` | Your role does not allow this action. | Ask an operator or admin. |
| `CSRF_FAILED` | The page's security token is missing or stale. | Reload the page. |
| `PAYLOAD_TOO_LARGE` | The policy is over the size limit (256 KB, 500 rules). | Split the policy. |
| `RATE_LIMITED` | Too many actions in a short time (60 a minute by default). | Wait a minute. |
| `NOT_FOUND` | The policy or version does not exist. | Pick it again from the list. |
| `INTERNAL` (with a ref) | Unexpected server error. | Give the `ref` code to your administrator. |

## 6. Accessibility

- Every control has a label for screen readers, and all actions work with the keyboard.
- Errors are announced, and the invalid field is marked and described.
- Severity is always written as a word, not shown only by colour.
- On a phone, each rule is shown as a card with labelled fields, and the page does not scroll sideways.
