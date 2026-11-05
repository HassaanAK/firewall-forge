/** FR-5 Version comparison: shows the engine's diff as a readable list of changes. */

interface PortRange {
  from: number;
  to: number;
}

interface DiffRule {
  id: string;
  name: string;
  action: string;
  protocol: string;
  src: string;
  dst: string;
  dstPorts: PortRange | null;
}

export interface PolicyDiff {
  defaultActionChanged: { before: string; after: string } | null;
  added: DiffRule[];
  removed: DiffRule[];
  modified: { ruleId: string; fields: { field: string; before: unknown; after: unknown }[] }[];
  moved: { ruleId: string; fromIndex: number; toIndex: number }[];
  unchangedCount: number;
}

const formatPorts = (p: PortRange | null) => (p === null ? "any" : p.from === p.to ? String(p.from) : `${p.from}-${p.to}`);

function formatValue(field: string, value: unknown): string {
  if (field === "dstPorts") return formatPorts(value as PortRange | null);
  return value === null || value === undefined ? "none" : String(value);
}

const describeRule = (r: DiffRule) => `${r.name}: ${r.action} ${r.protocol} ${r.src} → ${r.dst}, ports ${formatPorts(r.dstPorts)}`;

interface Change {
  kind: "added" | "removed" | "modified" | "moved" | "default";
  rule: string;
  detail: string;
}

const KIND_STYLE: Record<Change["kind"], string> = { added: "low", removed: "high", modified: "medium", moved: "", default: "medium" };

function toChanges(diff: PolicyDiff): Change[] {
  const changes: Change[] = [];
  if (diff.defaultActionChanged) {
    const { before, after } = diff.defaultActionChanged;
    changes.push({ kind: "default", rule: "Default action", detail: `${before} → ${after}` });
  }
  for (const r of diff.added) changes.push({ kind: "added", rule: r.id, detail: describeRule(r) });
  for (const r of diff.removed) changes.push({ kind: "removed", rule: r.id, detail: describeRule(r) });
  for (const m of diff.modified) {
    for (const f of m.fields) {
      changes.push({ kind: "modified", rule: m.ruleId, detail: `${f.field}: ${formatValue(f.field, f.before)} → ${formatValue(f.field, f.after)}` });
    }
  }
  for (const m of diff.moved) changes.push({ kind: "moved", rule: m.ruleId, detail: `position ${m.fromIndex + 1} → ${m.toIndex + 1}` });
  return changes;
}

export function DiffView({ from, to, diff }: { from: number; to: number; diff: PolicyDiff }) {
  const changes = toChanges(diff);
  return (
    <>
      <p className="muted">
        v{from} → v{to}: {diff.added.length} added · {diff.removed.length} removed · {diff.modified.length} modified · {diff.moved.length} moved · {diff.unchangedCount} unchanged
      </p>
      {changes.length === 0 ? (
        <p>No differences between these versions.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Change</th>
              <th>Rule</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {changes.map((c, i) => (
              <tr key={i}>
                <td>
                  <span className={`sev ${KIND_STYLE[c.kind]}`}>{c.kind}</span>
                </td>
                <td>
                  <code>{c.rule}</code>
                </td>
                <td>{c.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
