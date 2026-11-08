/**
 * History with full, comparable evidence (Member A, Day 3).
 * Every stored analysis/simulation can be expanded to its complete engine
 * evidence, and any two results can be selected and compared side by side —
 * for analyses, which findings were added or removed between them.
 */
import { Fragment, useState } from "react";
import type { Finding } from "../api";

export interface HistoryResult {
  id: string;
  version: number;
  kind: "analysis" | "simulation";
  input: any;
  output: any;
  engineVersion: string;
  createdAt: string;
  createdBy: string;
}

const findingKey = (f: Finding) => `${f.code}|${f.ruleId}|${(f.relatedRuleIds ?? (f.relatedRuleId ? [f.relatedRuleId] : [])).join(",")}`;

function summarise(r: HistoryResult): string {
  if (r.kind === "simulation") {
    const p = r.input;
    return `${p.protocol} ${p.src} → ${p.dst}${p.dstPort ? ":" + p.dstPort : ""} = ${r.output.decision}`;
  }
  return `${r.output.findings.length} finding${r.output.findings.length === 1 ? "" : "s"}`;
}

function FindingRows({ findings }: { findings: Finding[] }) {
  return (
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>Code</th>
          <th>Rule</th>
          <th>Evidence &amp; recommended action</th>
        </tr>
      </thead>
      <tbody>
        {findings.map((f, i) => (
          <tr key={i}>
            <td>
              <span className={`sev ${f.severity}`}>{f.severity}</span>
            </td>
            <td>
              <code>{f.code}</code>
            </td>
            <td>
              {f.ruleId}
              {(f.relatedRuleIds ?? (f.relatedRuleId ? [f.relatedRuleId] : [])).length > 0 && (
                <span className="muted"> ↔ {(f.relatedRuleIds ?? [f.relatedRuleId]).join(", ")}</span>
              )}
            </td>
            <td>
              {f.message}
              <br />
              <em className="muted">{f.recommendation}</em>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** The full evidence for one result — the same data the engine produced. */
function Evidence({ r }: { r: HistoryResult }) {
  if (r.kind === "simulation") {
    return (
      <div className="evidence">
        <p className={`decision ${r.output.decision}`}>{r.output.decision.toUpperCase()}</p>
        <p>{r.output.explanation}</p>
        <ol className="trace">
          {r.output.trace.map((t: any) => (
            <li key={t.ruleId} className={t.matched ? "hit" : ""}>
              <code>{t.ruleId}</code> — {t.reason}
            </li>
          ))}
        </ol>
        <p className="muted small">engine {r.engineVersion}</p>
      </div>
    );
  }
  const o = r.output;
  return (
    <div className="evidence">
      <p className="muted small">
        {(["critical", "high", "medium", "low", "info"] as const).map((s) => `${o.summary[s] ?? 0} ${s}`).join(" · ")} · engine {r.engineVersion}
        {o.thresholds ? ` · broad </${o.thresholds.broadPrefix}, wide >${o.thresholds.widePortCount} ports` : ""}
      </p>
      {o.findings.length === 0 ? <p>✅ No findings.</p> : <FindingRows findings={o.findings} />}
    </div>
  );
}

/** Compares two results. Two analyses get a real added/removed diff. */
function Comparison({ a, b }: { a: HistoryResult; b: HistoryResult }) {
  const [older, newer] = [a, b].sort((x, y) => (x.createdAt < y.createdAt ? -1 : 1));
  const label = (r: HistoryResult) => `${r.kind} · v${r.version} · ${r.createdAt}`;

  if (older.kind === "analysis" && newer.kind === "analysis") {
    const olderKeys = new Set<string>(older.output.findings.map(findingKey));
    const newerKeys = new Set<string>(newer.output.findings.map(findingKey));
    const added: Finding[] = newer.output.findings.filter((f: Finding) => !olderKeys.has(findingKey(f)));
    const removed: Finding[] = older.output.findings.filter((f: Finding) => !newerKeys.has(findingKey(f)));
    const unchanged = newer.output.findings.length - added.length;

    return (
      <div className="card compare">
        <h3>Compared evidence</h3>
        <p className="muted small">
          older: {label(older)} → newer: {label(newer)}
        </p>
        <p>
          <span className="added">+{added.length} added</span> · <span className="removed">−{removed.length} removed</span> · {unchanged} unchanged
        </p>
        {added.length > 0 && (
          <>
            <h4 className="added">Added in the newer result</h4>
            <FindingRows findings={added} />
          </>
        )}
        {removed.length > 0 && (
          <>
            <h4 className="removed">No longer present in the newer result</h4>
            <FindingRows findings={removed} />
          </>
        )}
        {added.length === 0 && removed.length === 0 && <p>No change in findings between these two results.</p>}
      </div>
    );
  }

  // Any other pairing (two simulations, or mixed): show both side by side.
  return (
    <div className="card compare">
      <h3>Compared evidence</h3>
      <div className="cols">
        <div>
          <p className="muted small">{label(older)}</p>
          <Evidence r={older} />
        </div>
        <div>
          <p className="muted small">{label(newer)}</p>
          <Evidence r={newer} />
        </div>
      </div>
    </div>
  );
}

export function HistoryPanel({ results }: { results: HistoryResult[] }) {
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<string[]>([]);
  const [showCompare, setShowCompare] = useState(false);

  if (results.length === 0) return <p className="muted">No analyses or simulations yet.</p>;

  const toggleExpand = (id: string) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });

  const toggleSelect = (id: string) => {
    setShowCompare(false);
    setSelected((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : prev.length < 2 ? [...prev, id] : [prev[1], id]));
  };

  const chosen = selected.map((id) => results.find((r) => r.id === id)).filter(Boolean) as HistoryResult[];

  return (
    <>
      <div className="row">
        <p className="muted small">Select two results to compare their evidence.</p>
        <button disabled={chosen.length !== 2} onClick={() => setShowCompare(true)}>
          Compare selected ({chosen.length}/2)
        </button>
      </div>
      <table>
        <thead>
          <tr>
            <th aria-label="Select" />
            <th>When</th>
            <th>Who</th>
            <th>Kind</th>
            <th>Version</th>
            <th>Result</th>
            <th aria-label="Evidence" />
          </tr>
        </thead>
        <tbody>
          {results.map((h) => (
            <Fragment key={h.id}>
              <tr>
                <td>
                  <input type="checkbox" checked={selected.includes(h.id)} onChange={() => toggleSelect(h.id)} aria-label={`Select ${h.kind} v${h.version}`} />
                </td>
                <td>{h.createdAt}</td>
                <td>{h.createdBy}</td>
                <td>{h.kind}</td>
                <td>v{h.version}</td>
                <td>{summarise(h)}</td>
                <td>
                  <button className="link" onClick={() => toggleExpand(h.id)}>
                    {expanded.has(h.id) ? "Hide" : "Show"} evidence
                  </button>
                </td>
              </tr>
              {expanded.has(h.id) && (
                <tr>
                  <td colSpan={7}>
                    <Evidence r={h} />
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
      {showCompare && chosen.length === 2 && <Comparison a={chosen[0]} b={chosen[1]} />}
    </>
  );
}
