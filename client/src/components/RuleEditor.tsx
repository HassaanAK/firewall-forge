/**
 * FR-1 Rule editor: the policy as an ordered table. Order matters (first match
 * wins), so rows can be moved with buttons, which also work from the keyboard.
 * Field errors come from the server (mapped by mapServerErrors) or from the few
 * checks the table needs to build a request at all.
 */
import { useEffect, useRef, type ReactNode } from "react";
import {
  duplicateRule,
  newRule,
  portsAllowed,
  PROTOCOLS,
  type Action,
  type FieldErrors,
  type PolicyDraft,
  type Protocol,
  type RuleDraft,
  type RuleField,
} from "../policy";

interface Props {
  draft: PolicyDraft;
  /** `touched` lists the error keys the edit may have fixed, so they can be cleared. */
  onChange: (next: PolicyDraft, touched: string[]) => void;
  readOnly: boolean;
  errors: FieldErrors;
  /** Rule to scroll to and highlight, e.g. from a finding. `seq` re-triggers the scroll for the same rule. */
  highlight?: { ruleId: string; seq: number } | null;
}

const errId = (key: string) => `err-${key.replace(/[^A-Za-z0-9_-]/g, "-")}`;

function FieldError({ errKey, errors }: { errKey: string; errors: FieldErrors }) {
  const msg = errors[errKey];
  return msg ? (
    <span className="field-error" id={errId(errKey)}>
      {msg}
    </span>
  ) : null;
}

/** Accessibility props for a control whose error (if any) is shown by <FieldError>. */
const invalidProps = (errKey: string, errors: FieldErrors) =>
  errors[errKey] ? { "aria-invalid": true as const, "aria-describedby": errId(errKey) } : {};

function Cell({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  return (
    <td data-label={label} className={className}>
      {children}
    </td>
  );
}

export function RuleEditor({ draft, onChange, readOnly, errors, highlight }: Props) {
  const tableRef = useRef<HTMLTableElement>(null);

  useEffect(() => {
    if (!highlight) return;
    const row = tableRef.current?.querySelector<HTMLTableRowElement>(`tr[data-rule-id="${CSS.escape(highlight.ruleId)}"]`);
    if (!row) return;
    row.scrollIntoView({ block: "center", behavior: "smooth" });
    row.focus({ preventScroll: true });
  }, [highlight]);

  const setRule = (key: number, patch: Partial<RuleDraft>) => {
    const touched = Object.keys(patch).map((f) => `${key}.${f}`);
    // Ports only exist for tcp/udp; clear them when switching away so nothing hidden is sent.
    if (patch.protocol && !portsAllowed(patch.protocol)) {
      patch = { ...patch, ports: "" };
      touched.push(`${key}.ports`);
    }
    onChange({ ...draft, rules: draft.rules.map((r) => (r.key === key ? { ...r, ...patch } : r)) }, touched);
  };

  const move = (index: number, delta: -1 | 1) => {
    const rules = [...draft.rules];
    const [row] = rules.splice(index, 1);
    rules.splice(index + delta, 0, row);
    onChange({ ...draft, rules }, []);
  };

  const remove = (key: number) =>
    onChange(
      { ...draft, rules: draft.rules.filter((r) => r.key !== key) },
      Object.keys(errors).filter((k) => k.startsWith(`${key}.`)),
    );

  const duplicate = (index: number) => {
    const rules = [...draft.rules];
    rules.splice(index + 1, 0, duplicateRule(draft, draft.rules[index]));
    onChange({ ...draft, rules }, []);
  };

  const text = (r: RuleDraft, field: RuleField & ("id" | "name" | "src" | "dst" | "comment"), label: string, opts: { placeholder?: string; maxLength: number }) => {
    const key = `${r.key}.${field}`;
    return readOnly ? (
      <span>{(r[field] as string) || "—"}</span>
    ) : (
      <>
        <input
          aria-label={`Rule ${r.id || "?"} ${label}`}
          value={r[field] as string}
          onChange={(e) => setRule(r.key, { [field]: e.target.value } as Partial<RuleDraft>)}
          placeholder={opts.placeholder}
          maxLength={opts.maxLength}
          spellCheck={false}
          {...invalidProps(key, errors)}
        />
        <FieldError errKey={key} errors={errors} />
      </>
    );
  };

  return (
    <div className="rule-editor">
      <div className="row wrap policy-meta">
        <label className="grow">
          Policy name
          {readOnly ? (
            <span>{draft.name}</span>
          ) : (
            <input value={draft.name} onChange={(e) => onChange({ ...draft, name: e.target.value }, ["name"])} maxLength={80} {...invalidProps("name", errors)} />
          )}
          <FieldError errKey="name" errors={errors} />
        </label>
        <label>
          Default action (no rule matches)
          {readOnly ? (
            <span>{draft.defaultAction}</span>
          ) : (
            <select
              value={draft.defaultAction}
              onChange={(e) => onChange({ ...draft, defaultAction: e.target.value as Action }, ["defaultAction"])}
              {...invalidProps("defaultAction", errors)}
            >
              <option value="deny">deny (recommended)</option>
              <option value="allow">allow</option>
            </select>
          )}
          <FieldError errKey="defaultAction" errors={errors} />
        </label>
      </div>
      {draft.defaultAction === "allow" && (
        <p className="warn" role="note">
          Traffic that matches no rule will be allowed. Least privilege recommends "deny".
        </p>
      )}

      <table className="rules-table" ref={tableRef}>
        <caption className="sr-only">Rules in evaluation order. The first rule that matches a packet decides.</caption>
        <thead>
          <tr>
            <th scope="col">#</th>
            <th scope="col">On</th>
            <th scope="col">ID</th>
            <th scope="col">Name</th>
            <th scope="col">Action</th>
            <th scope="col">Protocol</th>
            <th scope="col">Source</th>
            <th scope="col">Destination</th>
            <th scope="col">Dst ports</th>
            <th scope="col">Comment</th>
            {!readOnly && (
              <th scope="col">
                <span className="sr-only">Row actions</span>
              </th>
            )}
          </tr>
        </thead>
        <tbody>
          {draft.rules.length === 0 && (
            <tr>
              <td colSpan={readOnly ? 10 : 11} className="muted">
                No rules: every packet gets the default action ({draft.defaultAction}).
              </td>
            </tr>
          )}
          {draft.rules.map((r, i) => (
            <tr
              key={r.key}
              className={[r.enabled ? "" : "disabled", highlight?.ruleId === r.id ? "highlight" : ""].join(" ").trim() || undefined}
              data-rule-id={r.id}
              tabIndex={highlight?.ruleId === r.id ? -1 : undefined}
            >
              <Cell label="#" className="num">
                {i + 1}
              </Cell>
              <Cell label="On">
                <input
                  type="checkbox"
                  checked={r.enabled}
                  disabled={readOnly}
                  onChange={(e) => setRule(r.key, { enabled: e.target.checked })}
                  aria-label={`Rule ${r.id || i + 1} enabled`}
                />
              </Cell>
              <Cell label="ID">{text(r, "id", "id", { maxLength: 40 })}</Cell>
              <Cell label="Name">{text(r, "name", "name", { maxLength: 80 })}</Cell>
              <Cell label="Action">
                {readOnly ? (
                  <span className={`pill ${r.action}`}>{r.action}</span>
                ) : (
                  <select
                    className={`pill-select ${r.action}`}
                    value={r.action}
                    onChange={(e) => setRule(r.key, { action: e.target.value as Action })}
                    aria-label={`Rule ${r.id || i + 1} action`}
                    {...invalidProps(`${r.key}.action`, errors)}
                  >
                    <option value="allow">allow</option>
                    <option value="deny">deny</option>
                  </select>
                )}
                <FieldError errKey={`${r.key}.action`} errors={errors} />
              </Cell>
              <Cell label="Protocol">
                {readOnly ? (
                  <span>{r.protocol}</span>
                ) : (
                  <select
                    value={r.protocol}
                    onChange={(e) => setRule(r.key, { protocol: e.target.value as Protocol })}
                    aria-label={`Rule ${r.id || i + 1} protocol`}
                    {...invalidProps(`${r.key}.protocol`, errors)}
                  >
                    {PROTOCOLS.map((p) => (
                      <option key={p}>{p}</option>
                    ))}
                  </select>
                )}
                <FieldError errKey={`${r.key}.protocol`} errors={errors} />
              </Cell>
              <Cell label="Source">{text(r, "src", "source", { placeholder: "any / 10.0.0.5 / 10.0.0.0/24", maxLength: 40 })}</Cell>
              <Cell label="Destination">{text(r, "dst", "destination", { placeholder: "any / 10.0.0.5 / 10.0.0.0/24", maxLength: 40 })}</Cell>
              <Cell label="Dst ports">
                {!portsAllowed(r.protocol) ? (
                  <span className="muted" title="Ports apply only to tcp and udp">
                    {r.protocol === "icmp" ? "n/a" : "any"}
                  </span>
                ) : readOnly ? (
                  <span>{r.ports || "any"}</span>
                ) : (
                  <>
                    <input
                      className="ports"
                      aria-label={`Rule ${r.id || i + 1} destination ports`}
                      value={r.ports}
                      onChange={(e) => setRule(r.key, { ports: e.target.value })}
                      placeholder="any"
                      maxLength={11}
                      inputMode="numeric"
                      {...invalidProps(`${r.key}.ports`, errors)}
                    />
                    <FieldError errKey={`${r.key}.ports`} errors={errors} />
                  </>
                )}
              </Cell>
              <Cell label="Comment">{text(r, "comment", "comment", { maxLength: 300 })}</Cell>
              {!readOnly && (
                <Cell label="Actions" className="row-actions">
                  <button type="button" className="icon" onClick={() => move(i, -1)} disabled={i === 0} aria-label={`Move rule ${r.id || i + 1} up`} title="Move up">
                    ↑
                  </button>
                  <button
                    type="button"
                    className="icon"
                    onClick={() => move(i, 1)}
                    disabled={i === draft.rules.length - 1}
                    aria-label={`Move rule ${r.id || i + 1} down`}
                    title="Move down"
                  >
                    ↓
                  </button>
                  <button type="button" className="icon" onClick={() => duplicate(i)} aria-label={`Duplicate rule ${r.id || i + 1}`} title="Duplicate">
                    ⧉
                  </button>
                  <button type="button" className="icon danger" onClick={() => remove(r.key)} aria-label={`Delete rule ${r.id || i + 1}`} title="Delete">
                    ✕
                  </button>
                </Cell>
              )}
            </tr>
          ))}
        </tbody>
      </table>
      <FieldError errKey="rules" errors={errors} />

      {!readOnly && (
        <div className="row wrap">
          <button type="button" onClick={() => onChange({ ...draft, rules: [...draft.rules, newRule(draft)] }, ["rules"])}>
            + Add rule
          </button>
          <span className="muted small">Rules are checked top to bottom and the first match decides. Nothing is stored until you save.</span>
        </div>
      )}
    </div>
  );
}
