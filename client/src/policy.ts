/**
 * Policy model for the browser, and the conversions the table editor needs.
 *
 * These checks only make the editor friendlier (e.g. turning "8000-8080" into a
 * port range). The server re-validates everything in engine/validate.ts and is
 * the only authority on whether a policy is accepted.
 */

export type Action = "allow" | "deny";
export type Protocol = "tcp" | "udp" | "icmp" | "any";
export const PROTOCOLS: Protocol[] = ["tcp", "udp", "icmp", "any"];

export interface PortRange {
  from: number;
  to: number;
}

export interface Rule {
  id: string;
  name: string;
  action: Action;
  protocol: Protocol;
  src: string;
  dst: string;
  dstPorts: PortRange | null;
  enabled: boolean;
  comment?: string;
}

export interface Policy {
  name: string;
  defaultAction: Action;
  rules: Rule[];
}

/** One editable table row. `key` is a client-only React key; `ports` is free text. */
export interface RuleDraft {
  key: number;
  id: string;
  name: string;
  action: Action;
  protocol: Protocol;
  src: string;
  dst: string;
  ports: string;
  enabled: boolean;
  comment: string;
}

export interface PolicyDraft {
  name: string;
  defaultAction: Action;
  rules: RuleDraft[];
}

/** Editable fields of a row, as used in error keys like `${row.key}.src`. */
export type RuleField = Exclude<keyof RuleDraft, "key">;

/** Matches the server's MAX_BODY_KB default; the server enforces the real limit. */
export const MAX_IMPORT_BYTES = 256 * 1024;

let keySeq = 0;
const nextKey = () => ++keySeq;

/** Ports only mean something for tcp/udp (the server rejects them elsewhere). */
export const portsAllowed = (p: Protocol) => p === "tcp" || p === "udp";

export function formatPorts(p: PortRange | null | undefined): string {
  if (!p) return "";
  return p.from === p.to ? String(p.from) : `${p.from}-${p.to}`;
}

/** "" or "any" → null (any port), "443" → 443-443, "8000-8080" → 8000-8080. */
export function parsePorts(text: string): { ok: true; value: PortRange | null } | { ok: false; message: string } {
  const t = text.trim();
  if (t === "" || t.toLowerCase() === "any") return { ok: true, value: null };
  const m = /^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$/.exec(t);
  if (!m) return { ok: false, message: "Use a port (443), a range (8000-8080), or leave empty for any port" };
  const from = Number(m[1]);
  const to = m[2] === undefined ? from : Number(m[2]);
  if (from < 1 || to > 65535) return { ok: false, message: "Ports must be between 1 and 65535" };
  if (from > to) return { ok: false, message: "The first port of a range must not be larger than the last" };
  return { ok: true, value: { from, to } };
}

export function toDraft(policy: Policy): PolicyDraft {
  return {
    name: policy.name,
    defaultAction: policy.defaultAction,
    rules: policy.rules.map((r) => ({
      key: nextKey(),
      id: r.id,
      name: r.name,
      action: r.action,
      protocol: r.protocol,
      src: r.src,
      dst: r.dst,
      ports: formatPorts(r.dstPorts),
      enabled: r.enabled,
      comment: r.comment ?? "",
    })),
  };
}

/** Error keys: `name`, `defaultAction`, `rules`, or `${row.key}.${field}`. */
export type FieldErrors = Record<string, string>;

/**
 * Builds the policy to send. Fails only for things the table must resolve
 * itself (unparseable ports, empty addresses); everything else is left to the server.
 */
export function fromDraft(draft: PolicyDraft): { ok: true; policy: Policy } | { ok: false; errors: FieldErrors } {
  const errors: FieldErrors = {};
  const rules: Rule[] = draft.rules.map((d) => {
    let dstPorts: PortRange | null = null;
    if (portsAllowed(d.protocol)) {
      const p = parsePorts(d.ports);
      if (p.ok) dstPorts = p.value;
      else errors[`${d.key}.ports`] = p.message;
    }
    for (const f of ["src", "dst"] as const) {
      if (d[f].trim() === "") errors[`${d.key}.${f}`] = "Required: any, an IPv4 address, or a CIDR such as 10.0.0.0/24";
    }
    const rule: Rule = {
      id: d.id.trim(),
      name: d.name,
      action: d.action,
      protocol: d.protocol,
      src: d.src.trim(),
      dst: d.dst.trim(),
      dstPorts,
      enabled: d.enabled,
    };
    if (d.comment !== "") rule.comment = d.comment;
    return rule;
  });
  if (Object.keys(errors).length) return { ok: false, errors };
  return { ok: true, policy: { name: draft.name, defaultAction: draft.defaultAction, rules } };
}

/** Next free id of the form r<n>. */
export function nextRuleId(draft: PolicyDraft): string {
  const used = new Set(draft.rules.map((r) => r.id));
  let n = draft.rules.length + 1;
  while (used.has(`r${n}`)) n++;
  return `r${n}`;
}

/**
 * A new row. Source and destination start empty on purpose: the operator must
 * choose them, rather than inherit a silent "any".
 */
export function newRule(draft: PolicyDraft): RuleDraft {
  return { key: nextKey(), id: nextRuleId(draft), name: "New rule", action: "allow", protocol: "tcp", src: "", dst: "", ports: "", enabled: true, comment: "" };
}

export function duplicateRule(draft: PolicyDraft, r: RuleDraft): RuleDraft {
  return { ...r, key: nextKey(), id: nextRuleId(draft), name: `${r.name} (copy)`.slice(0, 80) };
}

/** Compares drafts by content, ignoring client-only row keys. */
export const draftSignature = (d: PolicyDraft) =>
  JSON.stringify({ name: d.name, defaultAction: d.defaultAction, rules: d.rules.map(({ key: _key, ...rest }) => rest) });

/** Accepts a Firewall Forge JSON export ({ format: "firewall-forge/v1", policy }) as well as a bare policy. */
export function unwrapImport(value: unknown): unknown {
  if (isObject(value) && value.format === "firewall-forge/v1" && "policy" in value) return value.policy;
  return value;
}

const RULE_KEYS = new Set(["id", "name", "action", "protocol", "src", "dst", "dstPorts", "enabled", "comment"]);
const POLICY_KEYS = new Set(["name", "defaultAction", "rules"]);

/**
 * Converts parsed JSON into table rows, or explains why the table cannot show
 * it. Anything it rejects can still be saved from the JSON tab, where the
 * server gives the authoritative verdict.
 */
export function draftFromJson(value: unknown): { ok: true; draft: PolicyDraft } | { ok: false; message: string } {
  const fail = (message: string) => ({ ok: false as const, message });
  if (!isObject(value)) return fail("The JSON must be an object with name, defaultAction and rules.");
  const extra = Object.keys(value).find((k) => !POLICY_KEYS.has(k));
  if (extra) return fail(`Unknown field "${extra}".`);
  if (typeof value.name !== "string") return fail('"name" must be text.');
  if (value.defaultAction !== "allow" && value.defaultAction !== "deny") return fail('"defaultAction" must be "allow" or "deny".');
  if (!Array.isArray(value.rules)) return fail('"rules" must be a list.');

  const rules: Rule[] = [];
  for (const [i, r] of value.rules.entries()) {
    const at = `Rule #${i + 1}`;
    if (!isObject(r)) return fail(`${at} must be an object.`);
    const unknown = Object.keys(r).find((k) => !RULE_KEYS.has(k));
    if (unknown) return fail(`${at} has an unknown field "${unknown}".`);
    for (const f of ["id", "name", "src", "dst"] as const) if (typeof r[f] !== "string") return fail(`${at}: "${f}" must be text.`);
    if (r.action !== "allow" && r.action !== "deny") return fail(`${at}: "action" must be "allow" or "deny".`);
    if (!PROTOCOLS.includes(r.protocol as Protocol)) return fail(`${at}: "protocol" must be one of ${PROTOCOLS.join(", ")}.`);
    if (r.enabled !== undefined && typeof r.enabled !== "boolean") return fail(`${at}: "enabled" must be true or false.`);
    if (r.comment !== undefined && typeof r.comment !== "string") return fail(`${at}: "comment" must be text.`);
    const p = r.dstPorts;
    const portsOk = p === null || p === undefined || (isObject(p) && Number.isInteger(p.from) && Number.isInteger(p.to) && Object.keys(p).length === 2);
    if (!portsOk) return fail(`${at}: "dstPorts" must be null or { "from": <port>, "to": <port> }.`);
    if (p && !portsAllowed(r.protocol as Protocol)) return fail(`${at}: ports are only allowed for tcp or udp.`);
    rules.push({
      id: r.id as string,
      name: r.name as string,
      action: r.action,
      protocol: r.protocol as Protocol,
      src: r.src as string,
      dst: r.dst as string,
      dstPorts: (p as PortRange | null | undefined) ?? null,
      enabled: (r.enabled as boolean | undefined) ?? true,
      comment: r.comment as string | undefined,
    });
  }
  return { ok: true, draft: toDraft({ name: value.name, defaultAction: value.defaultAction, rules }) };
}

/** Field names the server reports, mapped to the table column that shows them. */
const SERVER_FIELD: Record<string, RuleField> = { dstPorts: "ports" };

/**
 * Turns server validation details (paths like "rules.2.dstPorts.from") into
 * error keys for the rows that were submitted, so errors stay on the right row
 * even if rows are moved afterwards.
 */
export function mapServerErrors(details: { path: string; message: string }[] | undefined, submitted: PolicyDraft): FieldErrors {
  const errors: FieldErrors = {};
  for (const d of details ?? []) {
    const [top, index, field] = d.path.split(".");
    if (top === "rules" && index !== undefined) {
      const row = submitted.rules[Number(index)];
      if (!row) continue;
      const col = field ? (SERVER_FIELD[field] ?? (field as RuleField)) : "id";
      errors[`${row.key}.${col}`] ??= d.message;
    } else if (top) {
      errors[top] ??= d.message;
    }
  }
  return errors;
}

/** "rules.2.src" → "Rule #3 · src" for people reading an error list. */
export function describeErrorPath(path: string, policy?: { rules?: { id?: unknown }[] }): string {
  if (!path) return "(policy)";
  const [top, index, ...rest] = path.split(".");
  if (top !== "rules" || index === undefined || !/^\d+$/.test(index)) return path;
  const id = policy?.rules?.[Number(index)]?.id;
  const label = `Rule #${Number(index) + 1}${typeof id === "string" && id ? ` (${id})` : ""}`;
  return rest.length ? `${label} · ${rest.join(".")}` : label;
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
