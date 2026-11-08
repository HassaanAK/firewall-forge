/**
 * Compares two stored results, older first. Two analyses: which findings are
 * new, resolved or unchanged, and whether version, engine or thresholds moved
 * (so an admin's threshold change is visible next to its effect). Two
 * simulations: decision and deciding rule side by side.
 */
import { compareAnalyses, compareSimulations, formatTime, type StoredResult } from "../results";
import { FindingsTable } from "./FindingsView";
import { ResultDetail } from "./ResultDetail";

function label(r: StoredResult, name: string) {
  return (
    <>
      <strong>{name}</strong> · {r.kind} · v{r.version} · {formatTime(r.createdAt)} by {r.createdBy}
    </>
  );
}

function SideBySide({ rows }: { rows: { label: string; a: string; b: string; changed: boolean }[] }) {
  return (
    <table className="compare-table">
      <thead>
        <tr>
          <th scope="col"></th>
          <th scope="col">A (older)</th>
          <th scope="col">B (newer)</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.label} className={r.changed ? "changed" : undefined}>
            <th scope="row">
              {r.label}
              {r.changed && <span className="sr-only"> (changed)</span>}
            </th>
            <td>{r.a}</td>
            <td>
              {r.b}
              {r.changed && (
                <span className="change-mark" aria-hidden="true">
                  {" "}
                  ● changed
                </span>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function ResultCompare({ a, b }: { a: StoredResult; b: StoredResult }) {
  const header = (
    <ul className="compare-legend">
      <li>{label(a, "A")}</li>
      <li>{label(b, "B")}</li>
    </ul>
  );

  if (a.kind === "analysis" && b.kind === "analysis") {
    const c = compareAnalyses(a, b);
    return (
      <div className="compare">
        {header}
        <SideBySide rows={c.settings} />
        <p>
          <span className="sev high">{c.added.length} new</span> <span className="sev low">{c.resolved.length} resolved</span>{" "}
          <span className="sev">{c.unchanged.length} unchanged</span>
        </p>
        {c.added.length > 0 && (
          <>
            <h3>New in B</h3>
            <FindingsTable findings={c.added} />
          </>
        )}
        {c.resolved.length > 0 && (
          <>
            <h3>Resolved in B (present in A only)</h3>
            <FindingsTable findings={c.resolved} />
          </>
        )}
        {c.unchanged.length > 0 && (
          <details>
            <summary>Unchanged findings ({c.unchanged.length})</summary>
            <FindingsTable findings={c.unchanged} />
          </details>
        )}
      </div>
    );
  }

  if (a.kind === "simulation" && b.kind === "simulation") {
    const c = compareSimulations(a, b);
    return (
      <div className="compare">
        {header}
        {!c.samePacket && <p className="warn">These simulations used different packets, so a different decision may be expected.</p>}
        <SideBySide rows={c.rows} />
      </div>
    );
  }

  return (
    <div className="compare">
      {header}
      <p className="muted">These results are of different kinds, so they are shown side by side without a diff.</p>
      <div className="two-col">
        <div>
          <h3>A</h3>
          <ResultDetail result={a} />
        </div>
        <div>
          <h3>B</h3>
          <ResultDetail result={b} />
        </div>
      </div>
    </div>
  );
}
