/**
 * Unit tests for the table editor's conversions (client side, FR-1).
 * These cover only the editor's own logic; the server re-validates every policy.
 */
import { describe, expect, it } from "vitest";
import {
  describeErrorPath,
  draftFromJson,
  draftSignature,
  fromDraft,
  mapServerErrors,
  newRule,
  parsePorts,
  toDraft,
  unwrapImport,
  type Policy,
} from "./policy";

const sample: Policy = {
  name: "Office edge",
  defaultAction: "deny",
  rules: [
    { id: "r1", name: "Admin SSH", action: "allow", protocol: "tcp", src: "10.10.0.0/24", dst: "10.20.0.10", dstPorts: { from: 22, to: 22 }, enabled: true },
    { id: "r2", name: "Web", action: "allow", protocol: "tcp", src: "any", dst: "10.20.0.0/28", dstPorts: { from: 8000, to: 8080 }, enabled: false, comment: "staging" },
    { id: "r3", name: "Block guests", action: "deny", protocol: "any", src: "192.168.50.0/24", dst: "10.20.0.0/24", dstPorts: null, enabled: true },
  ],
};

describe("FR-1 editor: ports", () => {
  it.each([
    ["", null],
    ["any", null],
    [" ANY ", null],
    ["443", { from: 443, to: 443 }],
    ["8000-8080", { from: 8000, to: 8080 }],
    ["8000 - 8080", { from: 8000, to: 8080 }],
    ["1-65535", { from: 1, to: 65535 }],
  ])("accepts %j", (text, expected) => {
    expect(parsePorts(text)).toEqual({ ok: true, value: expected });
  });

  it.each(["0", "65536", "80-79", "http", "80,443", "-5", "1-2-3"])("rejects %j with a message", (text) => {
    const r = parsePorts(text);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.message.length).toBeGreaterThan(0);
  });
});

describe("FR-1 editor: draft round trip", () => {
  it("turns a policy into rows and back without changing it", () => {
    const r = fromDraft(toDraft(sample));
    expect(r).toEqual({ ok: true, policy: sample });
  });

  it("keeps the same JSON key order as the server, so an unedited policy is not 'changed'", () => {
    const r = fromDraft(toDraft(sample));
    expect(r.ok && JSON.stringify(r.policy)).toBe(JSON.stringify(sample));
  });

  it("drops ports for protocols that cannot have them", () => {
    const d = toDraft(sample);
    d.rules[0] = { ...d.rules[0], protocol: "icmp", ports: "22" };
    const r = fromDraft(d);
    expect(r.ok && r.policy.rules[0].dstPorts).toBeNull();
  });

  it("reports unparseable ports and empty addresses on the right row, before sending anything", () => {
    const d = toDraft(sample);
    d.rules[1] = { ...d.rules[1], ports: "web" };
    d.rules[2] = { ...d.rules[2], src: "  " };
    const r = fromDraft(d);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(Object.keys(r.errors).sort()).toEqual([`${d.rules[1].key}.ports`, `${d.rules[2].key}.src`].sort());
  });

  it("ignores client-only row keys when checking for unsaved changes", () => {
    expect(draftSignature(toDraft(sample))).toBe(draftSignature(toDraft(sample)));
  });

  it("gives new rows a free id and no implicit 'any' addresses", () => {
    const d = toDraft(sample);
    const r = newRule(d);
    expect(r.id).toBe("r4");
    expect(r.src).toBe("");
    expect(r.dst).toBe("");
    d.rules.push({ ...r, id: "r5" });
    expect(newRule(d).id).toBe("r6"); // skips ids already in use
  });
});

describe("FR-1 editor: JSON and import", () => {
  it("unwraps a Firewall Forge export so it can be re-imported", () => {
    const exported = { format: "firewall-forge/v1", engineVersion: "0.1.0", version: 3, policy: sample };
    expect(unwrapImport(exported)).toBe(sample);
    expect(unwrapImport(sample)).toBe(sample);
  });

  it("loads valid JSON into the table and defaults a missing 'enabled' to true", () => {
    const raw = JSON.parse(JSON.stringify(sample));
    delete raw.rules[0].enabled;
    const r = draftFromJson(raw);
    expect(r.ok && r.draft.rules[0].enabled).toBe(true);
  });

  it.each([
    ["not an object", [1, 2]],
    ["unknown policy field", { ...sample, owner: "x" }],
    ["unknown rule field", { ...sample, rules: [{ ...sample.rules[0], priority: 1 }] }],
    ["bad action", { ...sample, rules: [{ ...sample.rules[0], action: "permit" }] }],
    ["ports as text", { ...sample, rules: [{ ...sample.rules[0], dstPorts: "22" }] }],
    ["ports on icmp", { ...sample, rules: [{ ...sample.rules[0], protocol: "icmp" }] }],
  ])("refuses to show %s in the table, with a reason", (_label, value) => {
    const r = draftFromJson(value);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.message).toMatch(/\w/);
  });
});

describe("FR-1 editor: server errors", () => {
  it("maps server field paths onto the rows that were sent, even after rows move", () => {
    const d = toDraft(sample);
    const errors = mapServerErrors(
      [
        { path: "rules.1.src", message: "bad address" },
        { path: "rules.2.dstPorts.from", message: "too small" },
        { path: "rules.0", message: "Unrecognized key" },
        { path: "name", message: "required" },
        { path: "rules.9.src", message: "no such row" },
      ],
      d,
    );
    expect(errors).toEqual({
      [`${d.rules[1].key}.src`]: "bad address",
      [`${d.rules[2].key}.ports`]: "too small",
      [`${d.rules[0].key}.id`]: "Unrecognized key",
      name: "required",
    });
  });

  it("describes paths with the rule number and id", () => {
    expect(describeErrorPath("rules.1.src", sample)).toBe("Rule #2 (r2) · src");
    expect(describeErrorPath("rules.0", sample)).toBe("Rule #1 (r1)");
    expect(describeErrorPath("defaultAction", sample)).toBe("defaultAction");
    expect(describeErrorPath("", sample)).toBe("(policy)");
  });
});
