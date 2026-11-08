/**
 * History of stored analyses and simulations for one policy: filter, open one
 * to see its full evidence, or pick two to compare side by side.
 */
import { useEffect, useMemo, useState } from "react";
import { chronological, filterHistory, formatTime, summarizeResult, type HistoryFilter, type StoredResult } from "../results";
import { ResultCompare } from "./ResultCompare";
import { ResultDetail } from "./ResultDetail";

export function HistoryPanel({
  results,
  currentVersion,
  onShowRule,
}: {
  results: StoredResult[];
  /** Rule links only work for results of the version open in the editor. */
  currentVersion: number | null;
  onShowRule?: (id: string) => void;
}) {
  const [filter, setFilter] = useState<HistoryFilter>({ kind: "", version: 0 });
  const [picked, setPicked] = useState<string[]>([]);
  const [viewId, setViewId] = useState<string | null>(null);
  const [comparing, setComparing] = useState(false);

  // Forget selections whose results are no longer listed.
  useEffect(() => {
    const ids = new Set(results.map((r) => r.id));
    setPicked((p) => p.filter((id) => ids.has(id)));
    setViewId((v) => (v && ids.has(v) ? v : null));
  }, [results]);

  const versions = useMemo(() => [...new Set(results.map((r) => r.version))].sort((a, b) => b - a), [results]);
  const shown = filterHistory(results, filter);
  const byId = (id: string) => results.find((r) => r.id === id);
  const viewed = viewId ? byId(viewId) : undefined;
  const pair = picked.map(byId).filter((r): r is StoredResult => !!r);

  const togglePick = (id: string) => {
    setComparing(false);
    setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : p.length < 2 ? [...p, id] : p));
  };

  if (results.length === 0) return <p className="muted">No analyses or simulations yet.</p>;

  return (
    <div className="history">
      <div className="row wrap filters" role="group" aria-label="Filter history">
        <select aria-label="Filter by kind" value={filter.kind} onChange={(e) => setFilter({ ...filter, kind: e.target.value as HistoryFilter["kind"] })}>
          <option value="">All kinds</option>
          <option value="analysis">Analyses</option>
          <option value="simulation">Simulations</option>
        </select>
        <select aria-label="Filter by version" value={filter.version} onChange={(e) => setFilter({ ...filter, version: Number(e.target.value) })}>
          <option value={0}>All versions</option>
          {versions.map((v) => (
            <option key={v} value={v}>
              v{v}
            </option>
          ))}
        </select>
        <button
          type="button"
          className="primary"
          disabled={pair.length !== 2}
          onClick={() => {
            setComparing(true);
            setViewId(null);
          }}
        >
          Compare selected ({pair.length}/2)
        </button>
        {pair.length > 0 && (
          <button
            type="button"
            onClick={() => {
              setPicked([]);
              setComparing(false);
            }}
          >
            Clear selection
          </button>
        )}
        <span className="muted small grow" aria-live="polite">
          Showing {shown.length} of {results.length} (newest first; the server keeps the latest 50 in this list).
        </span>
      </div>

      <table className="history-table">
        <thead>
          <tr>
            <th scope="col">Compare</th>
            <th scope="col">When</th>
            <th scope="col">Who</th>
            <th scope="col">Kind</th>
            <th scope="col">Version</th>
            <th scope="col">Result</th>
            <th scope="col">
              <span className="sr-only">Details</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {shown.map((r) => (
            <tr key={r.id} className={r.id === viewId ? "selected" : undefined}>
              <td>
                <input
                  type="checkbox"
                  aria-label={`Select ${r.kind} from ${formatTime(r.createdAt)} for comparison`}
                  checked={picked.includes(r.id)}
                  disabled={!picked.includes(r.id) && picked.length >= 2}
                  onChange={() => togglePick(r.id)}
                />
              </td>
              <td className="nowrap">{formatTime(r.createdAt)}</td>
              <td>{r.createdBy}</td>
              <td>{r.kind}</td>
              <td>v{r.version}</td>
              <td>{summarizeResult(r)}</td>
              <td>
                <button
                  type="button"
                  aria-expanded={r.id === viewId}
                  onClick={() => {
                    setViewId(r.id === viewId ? null : r.id);
                    setComparing(false);
                  }}
                >
                  {r.id === viewId ? "Hide" : "View"}
                </button>
              </td>
            </tr>
          ))}
          {shown.length === 0 && (
            <tr>
              <td colSpan={7} className="muted">
                No results match these filters.
              </td>
            </tr>
          )}
        </tbody>
      </table>

      {comparing && pair.length === 2 && (
        <section className="detail" aria-label="Comparison of two results">
          <div className="row">
            <h3>Comparison</h3>
            <button type="button" onClick={() => setComparing(false)}>
              Close
            </button>
          </div>
          <ResultCompare {...toPair(pair, results)} />
        </section>
      )}

      {!comparing && viewed && (
        <section className="detail" aria-label="Result details">
          <div className="row">
            <h3>
              {viewed.kind === "analysis" ? "Analysis" : "Simulation"} of v{viewed.version}
            </h3>
            <button type="button" onClick={() => setViewId(null)}>
              Close
            </button>
          </div>
          <ResultDetail result={viewed} onShowRule={viewed.version === currentVersion ? onShowRule : undefined} />
        </section>
      )}
    </div>
  );
}

function toPair(pair: StoredResult[], all: StoredResult[]) {
  const [a, b] = chronological(pair[0], pair[1], (r) => all.indexOf(r));
  return { a, b };
}
