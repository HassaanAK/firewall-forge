/**
 * FR-2 / FR-3 dashboard view of one analysis: status, severity counts,
 * filters, and every finding with its evidence and recommended action.
 */
import { useMemo, useState } from "react";
import type { Finding } from "../api";
import {
  analysisStatus,
  filterFindings,
  formatThresholds,
  formatTime,
  NO_FINDING_FILTER,
  relatedIds,
  SEVERITIES,
  sortBySeverity,
  type AnalysisOutput,
  type FindingFilter,
  type Severity,
} from "../results";

export interface ResultMeta {
  resultId?: string;
  version: number;
  createdAt?: string;
  createdBy?: string;
}

/** A rule id that jumps to the rule in the editor when that is possible. */
export function RuleRef({ id, onShowRule }: { id: string; onShowRule?: (id: string) => void }) {
  if (id === "*") return <span className="muted">whole policy</span>;
  if (!onShowRule) return <code>{id}</code>;
  return (
    <button type="button" className="rule-ref" onClick={() => onShowRule(id)} title={`Show rule ${id} in the editor`}>
      <code>{id}</code>
    </button>
  );
}

export function StatusBar({ output, meta }: { output: AnalysisOutput; meta?: ResultMeta }) {
  const status = analysisStatus(output.summary);
  return (
    <div className="status-bar">
      <span className="status done">Completed</span>
      <span className={`status ${status.tone}`}>{status.label}</span>
      <span className="muted small">
        {meta && <>v{meta.version} · </>}engine {output.engineVersion} · thresholds: {formatThresholds(output.thresholds)}
        {meta?.createdAt && (
          <>
            {" "}
            · {formatTime(meta.createdAt)}
            {meta.createdBy && <> by {meta.createdBy}</>}
          </>
        )}
        {meta?.resultId && (
          <>
            {" "}
            · result <code title={meta.resultId}>{meta.resultId.slice(0, 8)}</code>
          </>
        )}
      </span>
    </div>
  );
}

export function FindingsTable({ findings, onShowRule }: { findings: Finding[]; onShowRule?: (id: string) => void }) {
  return (
    <table className="findings">
      <thead>
        <tr>
          <th scope="col">Severity</th>
          <th scope="col">Code</th>
          <th scope="col">Rule</th>
          <th scope="col">Evidence</th>
          <th scope="col">Recommended action</th>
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
            <td className="nowrap">
              <RuleRef id={f.ruleId} onShowRule={onShowRule} />
              {relatedIds(f).length > 0 && (
                <span className="muted">
                  {" "}
                  ↔{" "}
                  {relatedIds(f).map((id, j) => (
                    <span key={id}>
                      {j > 0 && ", "}
                      <RuleRef id={id} onShowRule={onShowRule} />
                    </span>
                  ))}
                </span>
              )}
            </td>
            <td>{f.message}</td>
            <td>{f.recommendation}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function FindingsView({ output, meta, onShowRule }: { output: AnalysisOutput; meta?: ResultMeta; onShowRule?: (id: string) => void }) {
  const [filter, setFilter] = useState<FindingFilter>(NO_FINDING_FILTER);
  const codes = useMemo(() => [...new Set(output.findings.map((f) => f.code))].sort(), [output]);
  const shown = useMemo(() => sortBySeverity(filterFindings(output.findings, filter)), [output, filter]);
  const filtered = filter.severities.length > 0 || filter.code !== "" || filter.text.trim() !== "";

  const toggle = (s: Severity) =>
    setFilter((f) => ({ ...f, severities: f.severities.includes(s) ? f.severities.filter((x) => x !== s) : [...f.severities, s] }));

  return (
    <div className="findings-view">
      <StatusBar output={output} meta={meta} />
      {output.findings.length === 0 ? (
        <p>✅ No findings: no unreachable, redundant or conflicting rules, and no least-privilege hints at these thresholds.</p>
      ) : (
        <>
          <div className="row wrap filters" role="group" aria-label="Filter findings">
            {SEVERITIES.map((s) => (
              <button
                key={s}
                type="button"
                className={`chip ${s}`}
                aria-pressed={filter.severities.includes(s)}
                disabled={(output.summary[s] ?? 0) === 0}
                onClick={() => toggle(s)}
              >
                {s} <span className="count">{output.summary[s] ?? 0}</span>
              </button>
            ))}
            <select aria-label="Filter by finding code" value={filter.code} onChange={(e) => setFilter({ ...filter, code: e.target.value })}>
              <option value="">All codes</option>
              {codes.map((c) => (
                <option key={c}>{c}</option>
              ))}
            </select>
            <input
              type="search"
              aria-label="Search findings"
              placeholder="Search rule id or text"
              value={filter.text}
              onChange={(e) => setFilter({ ...filter, text: e.target.value })}
              maxLength={80}
            />
            {filtered && (
              <button type="button" onClick={() => setFilter(NO_FINDING_FILTER)}>
                Clear filters
              </button>
            )}
          </div>
          <p className="muted small" aria-live="polite">
            Showing {shown.length} of {output.findings.length} findings, most severe first.
            {onShowRule && " Select a rule id to show it in the editor."}
          </p>
          {shown.length > 0 ? <FindingsTable findings={shown} onShowRule={onShowRule} /> : <p className="muted">No findings match these filters.</p>}
        </>
      )}
    </div>
  );
}
