/**
 * Main operator workflow: edit → analyze → simulate → compare → export.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, download, type PolicyReport, type User } from "../api";
import { ErrorBox } from "../components/ErrorBox";
import { FindingsView, type ResultMeta } from "../components/FindingsView";
import { HistoryPanel } from "../components/HistoryPanel";
import { RuleEditor } from "../components/RuleEditor";
import { SimulationView } from "../components/SimulationView";
import type { AnalysisOutput, Packet, SimulationOutput, StoredResult } from "../results";
import {
  draftFromJson,
  draftSignature,
  fromDraft,
  mapServerErrors,
  MAX_IMPORT_BYTES,
  toDraft,
  unwrapImport,
  type FieldErrors,
  type Policy,
  type PolicyDraft,
} from "../policy";
import { DiffView, type PolicyDiff } from "./DiffView";

interface PolicySummary {
  id: string;
  name: string;
  latestVersion: number;
  updatedAt: string;
}
interface VersionInfo {
  version: number;
  comment: string | null;
  createdAt: string;
  createdBy: string;
}

const NEW_POLICY_TEMPLATE: Policy = {
  name: "New policy",
  defaultAction: "deny",
  rules: [
    { id: "r1", name: "Allow HTTPS to web", action: "allow", protocol: "tcp", src: "any", dst: "10.0.0.10", dstPorts: { from: 443, to: 443 }, enabled: true },
  ],
};

type EditorMode = "table" | "json";

const metaOf = (r: StoredResult): ResultMeta => ({ resultId: r.id, version: r.version, createdAt: r.createdAt, createdBy: r.createdBy });

export function PolicyWorkspace({ user }: { user: User }) {
  const canEdit = user.role !== "viewer";
  const [policies, setPolicies] = useState<PolicySummary[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [versions, setVersions] = useState<VersionInfo[]>([]);
  const [version, setVersion] = useState<number | null>(null);
  const [comment, setComment] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");

  // Editor: the table works on `draft`, the JSON tab on `jsonText`. `baseline` is
  // the loaded policy's signature, so we can tell whether there are unsaved edits.
  const [mode, setMode] = useState<EditorMode>("table");
  const [draft, setDraft] = useState<PolicyDraft>(() => toDraft(NEW_POLICY_TEMPLATE));
  const [jsonText, setJsonText] = useState("");
  const [jsonError, setJsonError] = useState("");
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({});
  const [baseline, setBaseline] = useState(() => draftSignature(toDraft(NEW_POLICY_TEMPLATE)));
  const [submitted, setSubmitted] = useState<unknown>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  // The analysis shown in card 2 is the newest stored one for the open version,
  // so viewers (who cannot run analyses) still see the current status.
  const [analysis, setAnalysis] = useState<{ output: AnalysisOutput; meta: ResultMeta } | null>(null);
  const [packet, setPacket] = useState({ protocol: "tcp", src: "10.10.0.5", dst: "10.20.0.10", dstPort: "22" });
  const [sim, setSim] = useState<{ packet: Packet; output: SimulationOutput; meta: ResultMeta } | null>(null);
  const [cmp, setCmp] = useState<{ from: number; to: number; diff: PolicyDiff } | null>(null);
  const [cmpChoice, setCmpChoice] = useState<{ from?: number; to?: number }>({});
  const [history, setHistory] = useState<StoredResult[]>([]);
  const [highlight, setHighlight] = useState<{ ruleId: string; seq: number } | null>(null);
  const [report, setReport] = useState<PolicyReport | null>(null);

  const refreshList = useCallback(async () => {
    const r = await api<{ policies: PolicySummary[] }>("GET", "/policies");
    setPolicies(r.policies);
    return r.policies;
  }, []);

  /** Puts a policy into both editor views and marks it as the unmodified baseline. */
  const openInEditor = useCallback((policy: Policy) => {
    const d = toDraft(policy);
    setDraft(d);
    setBaseline(draftSignature(d));
    setJsonText(JSON.stringify(policy, null, 2));
    setJsonError("");
    setFieldErrors({});
  }, []);

  const fetchHistory = useCallback(async (id: string) => (await api<{ results: StoredResult[] }>("GET", `/policies/${id}/results`)).results, []);

  const load = useCallback(
    async (id: string, v?: number) => {
      setError(null);
      setSim(null);
      setCmp(null);
      setCmpChoice({});
      setHighlight(null);
      setReport(null);
      const [p, vs, h] = await Promise.all([
        api("GET", `/policies/${id}${v ? `?version=${v}` : ""}`),
        api<{ versions: VersionInfo[] }>("GET", `/policies/${id}/versions`),
        fetchHistory(id),
      ]);
      setSelected(id);
      setVersion(p.version);
      setVersions(vs.versions);
      setHistory(h);
      // History is newest first: the first analysis of this version is the latest.
      const latest = h.find((r) => r.kind === "analysis" && r.version === p.version);
      setAnalysis(latest?.kind === "analysis" ? { output: latest.output, meta: metaOf(latest) } : null);
      openInEditor(p.policy);
    },
    [openInEditor, fetchHistory],
  );

  useEffect(() => {
    refreshList()
      .then((list) => list[0] && load(list[0].id))
      .catch(setError);
  }, [refreshList, load]);

  const run = async (fn: () => Promise<void>) => {
    setError(null);
    setNotice("");
    try {
      await fn();
    } catch (e) {
      setError(e);
    }
  };

  // ---- editor state helpers ----

  const dirty = (() => {
    if (mode === "table") return draftSignature(draft) !== baseline;
    try {
      const r = draftFromJson(JSON.parse(jsonText));
      return !r.ok || draftSignature(r.draft) !== baseline;
    } catch {
      return true;
    }
  })();

  // Warn before closing the tab with unsaved edits.
  useEffect(() => {
    if (!dirty) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);

  /** Asks before throwing away unsaved edits. */
  const confirmDiscard = () => !dirty || window.confirm("The editor has unsaved changes. Discard them?");

  const editDraft = (next: PolicyDraft, touched: string[]) => {
    setDraft(next);
    if (touched.some((k) => k in fieldErrors)) {
      setFieldErrors((prev) => {
        const copy = { ...prev };
        for (const k of touched) delete copy[k];
        return copy;
      });
    }
  };

  const showJson = () => {
    const r = fromDraft(draft);
    if (!r.ok) {
      setFieldErrors(r.errors);
      setError(new ApiError(400, "CHECK_FIELDS", "Fix the highlighted fields before switching to JSON"));
      return;
    }
    setError(null);
    setJsonText(JSON.stringify(r.policy, null, 2));
    setJsonError("");
    setMode("json");
  };

  /** Switches to the table; returns false (and explains) if the JSON can't be shown as one. */
  const showTable = (): boolean => {
    let value: unknown;
    try {
      value = JSON.parse(jsonText);
    } catch {
      setJsonError("This is not valid JSON, so it can't be shown as a table. Fix it or save it to see the server's error.");
      return false;
    }
    const r = draftFromJson(value);
    if (!r.ok) {
      setJsonError(`The table can't show this policy: ${r.message} You can still save it from here; the server will validate it.`);
      return false;
    }
    setDraft(r.draft);
    setJsonError("");
    setFieldErrors({});
    setMode("table");
    return true;
  };

  const importFile = (file: File) =>
    run(async () => {
      // Quick checks for a helpful message; the server validates type, size and content again on save.
      if (!/\.json$/i.test(file.name) && file.type !== "application/json") throw new ApiError(415, "UNSUPPORTED_FILE", "Choose a .json file");
      if (file.size > MAX_IMPORT_BYTES) throw new ApiError(413, "FILE_TOO_LARGE", `The file is larger than ${MAX_IMPORT_BYTES / 1024} KB`);
      let value: unknown;
      try {
        value = unwrapImport(JSON.parse(await file.text()));
      } catch {
        throw new ApiError(400, "INVALID_JSON", "The file is not valid JSON");
      }
      const r = draftFromJson(value);
      setJsonText(JSON.stringify(value, null, 2));
      setFieldErrors({});
      if (r.ok) {
        setDraft(r.draft);
        setJsonError("");
        setMode("table");
      } else {
        setJsonError(`Opened in the JSON tab because the table can't show it: ${r.message}`);
        setMode("json");
      }
      setNotice(`Imported ${file.name}. Nothing is stored until you ${selected ? "save a new version" : "create the policy"}, and the server validates it then.`);
    });

  const save = () =>
    run(async () => {
      let policy: unknown;
      const sentDraft = mode === "table" ? draft : null;
      if (sentDraft) {
        const r = fromDraft(sentDraft);
        if (!r.ok) {
          setFieldErrors(r.errors);
          throw new ApiError(400, "CHECK_FIELDS", "Fix the highlighted fields before saving");
        }
        policy = r.policy;
      } else {
        try {
          policy = JSON.parse(jsonText);
        } catch {
          throw new ApiError(400, "INVALID_JSON", "The editor does not contain valid JSON");
        }
      }
      setSubmitted(policy);
      const body = { policy, comment: comment || undefined };
      try {
        if (!selected) {
          const r = await api("POST", "/policies", body);
          await refreshList();
          await load(r.policyId);
          setNotice(r.unchanged ? `An identical policy already exists, so it was opened instead (version ${r.version}).` : "Policy created (version 1).");
        } else {
          const r = await api("POST", `/policies/${selected}/versions`, body);
          await refreshList();
          await load(selected);
          setNotice(r.unchanged ? `No changes — still version ${r.version}.` : `Saved as version ${r.version}.`);
        }
      } catch (e) {
        // Put the server's field errors on the rows that were sent.
        if (e instanceof ApiError && sentDraft) setFieldErrors(mapServerErrors(e.details, sentDraft));
        throw e;
      }
      setComment("");
    });

  const startNewPolicy = () => {
    if (!confirmDiscard()) return;
    setError(null);
    setNotice("");
    setSelected(null);
    setVersions([]);
    setVersion(null);
    setAnalysis(null);
    setSim(null);
    setCmp(null);
    setReport(null);
    setHistory([]);
    openInEditor(NEW_POLICY_TEMPLATE);
  };

  /** Refreshes history and returns the stored copy of a new result, for its time and author. */
  const storedCopy = async (resultId: string) => {
    const h = await fetchHistory(selected!);
    setHistory(h);
    return h.find((r) => r.id === resultId);
  };

  const analyze = () =>
    run(async () => {
      const r = await api<AnalysisOutput & { resultId: string; version: number }>("POST", `/policies/${selected}/analyze?version=${version}`, {});
      const stored = await storedCopy(r.resultId);
      setAnalysis({ output: r, meta: stored ? metaOf(stored) : { resultId: r.resultId, version: r.version } });
    });

  const simulate = () =>
    run(async () => {
      const p: Record<string, unknown> = { protocol: packet.protocol, src: packet.src.trim(), dst: packet.dst.trim() };
      if (packet.protocol !== "icmp") p.dstPort = Number(packet.dstPort);
      const r = await api<SimulationOutput & { resultId: string; version: number; packet: Packet }>("POST", `/policies/${selected}/simulate?version=${version}`, {
        packet: p,
      });
      const stored = await storedCopy(r.resultId);
      setSim({ packet: r.packet, output: r, meta: stored ? metaOf(stored) : { resultId: r.resultId, version: r.version } });
    });

  /** Shows a rule from a finding or trace in the table editor. */
  const showRule = (ruleId: string) => {
    // showTable stays in JSON mode (with a message) if the text can't be shown as a table.
    if (mode === "json" && !showTable()) return;
    setHighlight((h) => ({ ruleId, seq: (h?.seq ?? 0) + 1 }));
  };

  const compare = (from: number, to: number) =>
    run(async () => {
      setCmp(await api("GET", `/policies/${selected}/diff?from=${from}&to=${to}`));
    });

  const exportAs = (format: "json" | "iptables") =>
    run(async () => {
      const hash = await download(`/policies/${selected}/export?format=${format}&version=${version}`);
      setNotice(`Exported. SHA-256: ${hash}`);
    });

  const previewReport = () =>
    run(async () => {
      setReport(await api<PolicyReport>("GET", `/policies/${selected}/report?version=${version}`));
    });

  const downloadReport = () =>
    run(async () => {
      const hash = await download(`/policies/${selected}/report?format=html&version=${version}`);
      setNotice(`Report downloaded for v${version}. SHA-256: ${hash}`);
    });

  // Default to the two newest versions until the user picks others.
  const compareFrom = cmpChoice.from ?? versions[1]?.version;
  const compareTo = cmpChoice.to ?? versions[0]?.version;

  return (
    <div className="workspace">
      <aside className="card">
        <h2>Policies</h2>
        <ul className="list">
          {policies.map((p) => (
            <li key={p.id}>
              <button
                className={p.id === selected ? "link active" : "link"}
                aria-current={p.id === selected ? "true" : undefined}
                onClick={() => confirmDiscard() && run(() => load(p.id))}
              >
                {p.name} <span className="muted">v{p.latestVersion}</span>
              </button>
            </li>
          ))}
        </ul>
        {canEdit && <button onClick={startNewPolicy}>+ New policy</button>}
      </aside>

      <section className="stack">
        <ErrorBox error={error} policy={submitted as Policy | undefined} />
        {notice && (
          <div className="notice" role="status">
            {notice}
          </div>
        )}

        {/* FR-1 Rule editor */}
        <div className="card">
          <div className="row wrap">
            <h2 className="grow">
              1 · Rule editor {selected ? <span className="muted">· editing v{version}</span> : <span className="muted">· new policy</span>}
              {dirty && canEdit && <span className="badge">Unsaved changes</span>}
            </h2>
            {versions.length > 0 && (
              <select
                aria-label="Version to open"
                value={version ?? ""}
                onChange={(e) => {
                  const v = Number(e.target.value);
                  if (confirmDiscard()) run(() => load(selected!, v));
                }}
              >
                {versions.map((v) => (
                  <option key={v.version} value={v.version}>
                    v{v.version} · {v.createdBy} · {v.createdAt}
                    {v.comment ? ` · ${v.comment}` : ""}
                  </option>
                ))}
              </select>
            )}
            <div className="segmented" role="group" aria-label="Editor view">
              <button type="button" aria-pressed={mode === "table"} onClick={() => mode !== "table" && showTable()}>
                Table
              </button>
              <button type="button" aria-pressed={mode === "json"} onClick={() => mode !== "json" && showJson()}>
                JSON
              </button>
            </div>
            {canEdit && (
              <>
                <button type="button" onClick={() => confirmDiscard() && fileInput.current?.click()}>
                  Import .json
                </button>
                <input
                  ref={fileInput}
                  type="file"
                  accept=".json,application/json"
                  hidden
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    e.target.value = ""; // allow re-importing the same file
                    if (f) importFile(f);
                  }}
                />
              </>
            )}
          </div>

          {mode === "table" ? (
            <RuleEditor draft={draft} onChange={editDraft} readOnly={!canEdit} errors={fieldErrors} highlight={highlight} />
          ) : (
            <>
              {jsonError && (
                <p className="warn" role="alert">
                  {jsonError}
                </p>
              )}
              <textarea
                className="code"
                aria-label="Policy JSON"
                value={jsonText}
                onChange={(e) => {
                  setJsonText(e.target.value);
                  setJsonError("");
                }}
                readOnly={!canEdit}
                rows={18}
                spellCheck={false}
              />
            </>
          )}

          {canEdit && (
            <div className="row">
              <input aria-label="Change comment" placeholder="Change comment (optional)" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={200} />
              <button className="primary" onClick={save}>
                {selected ? "Save new version" : "Create policy"}
              </button>
            </div>
          )}
        </div>

        {selected && (
          <>
            {dirty && canEdit && (
              <p className="warn" role="note">
                Analysis, simulation, comparison and export use the saved v{version}. Save your edits to include them.
              </p>
            )}
            {/* FR-2 + FR-3 */}
            <div className="card">
              <div className="row">
                <h2>2 · Shadow / conflict detection & least-privilege hints</h2>
                {canEdit && <button onClick={analyze}>Analyze v{version}</button>}
              </div>
              {analysis ? (
                <FindingsView key={analysis.meta.resultId} output={analysis.output} meta={analysis.meta} onShowRule={showRule} />
              ) : (
                <p className="muted">{canEdit ? `v${version} has not been analyzed yet.` : `No analysis of v${version} yet. An operator can run one.`}</p>
              )}
            </div>

            {/* FR-4 */}
            <div className="card">
              <h2>3 · Packet simulator</h2>
              {canEdit ? (
                <div className="row wrap">
                  <select aria-label="Protocol" value={packet.protocol} onChange={(e) => setPacket({ ...packet, protocol: e.target.value })}>
                    <option>tcp</option>
                    <option>udp</option>
                    <option>icmp</option>
                  </select>
                  <input aria-label="Source IP" value={packet.src} onChange={(e) => setPacket({ ...packet, src: e.target.value })} placeholder="src IP" />
                  <input aria-label="Destination IP" value={packet.dst} onChange={(e) => setPacket({ ...packet, dst: e.target.value })} placeholder="dst IP" />
                  {packet.protocol !== "icmp" && (
                    <input aria-label="Destination port" value={packet.dstPort} onChange={(e) => setPacket({ ...packet, dstPort: e.target.value })} placeholder="port" size={6} />
                  )}
                  <button onClick={simulate}>Simulate</button>
                </div>
              ) : (
                <p className="muted">Operators can run simulations.</p>
              )}
              {sim && <SimulationView packet={sim.packet} output={sim.output} meta={sim.meta} onShowRule={sim.meta.version === version ? showRule : undefined} />}
            </div>

            {/* FR-5 */}
            <div className="card">
              <h2>4 · Version comparison</h2>
              {versions.length < 2 ? (
                <p className="muted">Save a second version to compare.</p>
              ) : (
                <div className="row wrap">
                  <select aria-label="Compare from version" value={compareFrom} onChange={(e) => setCmpChoice({ ...cmpChoice, from: Number(e.target.value) })}>
                    {versions.map((v) => (
                      <option key={v.version} value={v.version}>
                        v{v.version}
                      </option>
                    ))}
                  </select>
                  <span aria-hidden="true">→</span>
                  <select aria-label="Compare to version" value={compareTo} onChange={(e) => setCmpChoice({ ...cmpChoice, to: Number(e.target.value) })}>
                    {versions.map((v) => (
                      <option key={v.version} value={v.version}>
                        v{v.version}
                      </option>
                    ))}
                  </select>
                  <button onClick={() => compare(compareFrom, compareTo)}>Compare</button>
                </div>
              )}
              {cmp && <DiffView from={cmp.from} to={cmp.to} diff={cmp.diff} />}
            </div>

            {/* FR-6 */}
            {canEdit && (
              <div className="card">
                <h2>5 · Policy export & report</h2>
                <div className="row wrap">
                  <button onClick={() => exportAs("json")}>Export JSON</button>
                  <button onClick={() => exportAs("iptables")}>Export iptables-style</button>
                  <button onClick={previewReport}>Preview report</button>
                  <button className="primary" onClick={downloadReport}>
                    Download report (HTML)
                  </button>
                </div>
                <p className="muted small">
                  Exports and reports are for v{version} and are recorded in the audit log with their SHA-256. The report is sanitized: it includes the
                  analysis, rules, recent simulations and version history, but no usernames or IP addresses of users. Open it in a browser and use
                  Print → Save as PDF for a PDF copy.
                </p>
                {report && (
                  <>
                    <h3>Report preview</h3>
                    <p className="muted small">
                      {report.policy.name} · v{report.policy.version} · default {report.policy.defaultAction} · {report.policy.ruleCount} rules ({report.policy.enabledCount} enabled,{" "}
                      {report.policy.disabledCount} disabled) · engine {report.engineVersion} · generated {report.generatedAt}
                    </p>
                    <p className="muted">
                      {(["critical", "high", "medium", "low", "info"] as const).map((s) => `${report.summary[s]} ${s}`).join(" · ")} — {report.totalFindings}{" "}
                      finding{report.totalFindings === 1 ? "" : "s"}
                    </p>
                    {report.findings.length === 0 ? (
                      <p>✅ No shadowing, conflicts or least-privilege hints.</p>
                    ) : (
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
                          {report.findings.map((f, i) => (
                            <tr key={i}>
                              <td>
                                <span className={`sev ${f.severity}`}>{f.severity}</span>
                              </td>
                              <td>
                                <code>{f.code}</code>
                              </td>
                              <td>
                                {f.ruleName} <span className="muted">{f.ruleId}</span>
                                {f.relatedRuleIds.length > 0 && <span className="muted"> ↔ {f.relatedRuleIds.join(", ")}</span>}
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
                    )}
                  </>
                )}
              </div>
            )}

            <div className="card">
              <h2>History & result comparison</h2>
              <HistoryPanel key={selected} results={history} currentVersion={version} onShowRule={showRule} />
            </div>
          </>
        )}
      </section>
    </div>
  );
}
