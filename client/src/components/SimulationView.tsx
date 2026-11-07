/** FR-4 explainable decision: the verdict, which rule made it, and the full first-match trace. */
import { formatPacket, formatTime, type Packet, type SimulationOutput } from "../results";
import { RuleRef, type ResultMeta } from "./FindingsView";

export function SimulationView({
  packet,
  output,
  meta,
  onShowRule,
}: {
  packet: Packet;
  output: SimulationOutput;
  meta?: ResultMeta;
  onShowRule?: (id: string) => void;
}) {
  return (
    <div className="simulation-view">
      <div className="status-bar">
        <span className="status done">Completed</span>
        <span className={`decision ${output.decision}`}>{output.decision.toUpperCase()}</span>
        <span className="muted small">
          {formatPacket(packet)} · {meta && <>v{meta.version} · </>}engine {output.engineVersion}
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
      <p>
        {output.explanation}
        {output.matchedRuleId && onShowRule && (
          <>
            {" "}
            <RuleRef id={output.matchedRuleId} onShowRule={onShowRule} />
          </>
        )}
      </p>
      <ol className="trace" aria-label="Rules checked, in order">
        {output.trace.map((t) => (
          <li key={t.ruleId} className={t.matched ? "hit" : ""}>
            <code>{t.ruleId}</code> — {t.reason}
          </li>
        ))}
        {output.matchedRuleId === null && (
          <li className="hit">
            <span className="muted">default action</span> — {output.decision}
          </li>
        )}
      </ol>
    </div>
  );
}
