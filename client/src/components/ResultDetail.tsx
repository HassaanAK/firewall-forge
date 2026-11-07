/** Full view of one stored result, with the evidence needed to reproduce it. */
import type { StoredResult } from "../results";
import { FindingsView } from "./FindingsView";
import { SimulationView } from "./SimulationView";

export function ResultDetail({ result, onShowRule }: { result: StoredResult; onShowRule?: (id: string) => void }) {
  const meta = { resultId: result.id, version: result.version, createdAt: result.createdAt, createdBy: result.createdBy };
  return result.kind === "analysis" ? (
    <FindingsView output={result.output} meta={meta} onShowRule={onShowRule} />
  ) : (
    <SimulationView packet={result.input} output={result.output} meta={meta} onShowRule={onShowRule} />
  );
}
