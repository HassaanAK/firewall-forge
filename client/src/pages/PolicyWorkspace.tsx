/**
 * Main operator workflow: edit → analyze → simulate → compare → export.
 * TODO(team): replace the JSON textarea with a proper table-based rule editor.
 */
import { useCallback, useEffect, useState } from "react";
import { api, ApiError, download, type Finding, type PolicyReport, type User } from "../api";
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

const NEW_POLICY_TEMPLATE = {
  name: "New policy",
  defaultAction: "deny",
  rules: [
    { id: "r1", name: "Allow HTTPS to web", action: "allow", protocol: "tcp", src: "any", dst: "10.0.0.10", dstPorts: { from: 443, to: 443 }, enabled: true },
  ],
};

function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null;
  const e = error as ApiError;
  return (
    <div className="error" role="alert">
      <strong>{e.code ?? "Error"}:</strong> {e.message}
      {e.details && (
        <ul>
          {e.details.map((d, i) => (
            <li key={i}>
              <code>{d.path || "(root)"}</code> — {d.message}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function PolicyWorkspace({ user }: { user: User }) {
  const canEdit = user.role !== "viewer";
  const [policies, setPolicies] = useState<PolicySummary[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [versions, setVersions] = useState<VersionInfo[]>([]);
  const [version, setVersion] = useState<number | null>(null);
  const [text, setText] = useState("");
  const [comment, setComment] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");

  const [analysis, setAnalysis] = useState<{ findings: Finding[]; summary: Record<string, number>; engineVersion: string } | null>(null);
  const [packet, setPacket] = useState({ protocol: "tcp", src: "10.10.0.5", dst: "10.20.0.10", dstPort: "22" });
  const [sim, setSim] = useState<any>(null);
  const [cmp, setCmp] = useState<{ from: number; to: number; diff: PolicyDiff } | null>(null);
  const [cmpChoice, setCmpChoice] = useState<{ from?: number; to?: number }>({});
  const [history, setHistory] = useState<any[]>([]);
  const [report, setReport] = useState<PolicyReport | null>(null);

  const refreshList = useCallback(async () => {
    const r = await api<{ policies: PolicySummary[] }>("GET", "/policies");
    setPolicies(r.policies);
    return r.policies;
  }, []);

  const load = useCallback(async (id: string, v?: number) => {
    setError(null);
    setAnalysis(null);
    setSim(null);
    setCmp(null);
    setCmpChoice({});
    setReport(null);
    const [p, vs, h] = await Promise.all([
      api("GET", `/policies/${id}${v ? `?version=${v}` : ""}`),
      api<{ versions: VersionInfo[] }>("GET", `/policies/${id}/versions`),
      api<{ results: any[] }>("GET", `/policies/${id}/results`),
    ]);
    setSelected(id);
    setVersion(p.version);
    setVersions(vs.versions);
    setHistory(h.results);
    setText(JSON.stringify(p.policy, null, 2));
  }, []);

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

  const parseEditor = () => {
    try {
      return JSON.parse(text);
    } catch {
      throw new ApiError(400, "INVALID_JSON", "The editor does not contain valid JSON");
    }
  };

  const save = () =>
    run(async () => {
      const body = { policy: parseEditor(), comment: comment || undefined };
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
      setComment("");
    });

  const analyze = () =>
    run(async () => {
      setAnalysis(await api("POST", `/policies/${selected}/analyze?version=${version}`, {}));
      setHistory((await api("GET", `/policies/${selected}/results`)).results);
    });

  const simulate = () =>
    run(async () => {
      const p: Record<string, unknown> = { protocol: packet.protocol, src: packet.src.trim(), dst: packet.dst.trim() };
      if (packet.protocol !== "icmp") p.dstPort = Number(packet.dstPort);
      setSim(await api("POST", `/policies/${selected}/simulate?version=${version}`, { packet: p }));
      setHistory((await api("GET", `/policies/${selected}/results`)).results);
    });

  const compare = (from: number, to: number) =>
    run(async () => {
      setCmp(await api("GET", `/policies/${selected}/diff?from=${from}&to=${to}`));
    });

  const exportAs = (format: "json" | "iptables") =>
    run(async () => {
      const hash = await download(`/policies/${selected}/export?format=${format}&version=${version}`);
      setNotice(`Exported. SHA-256: ${hash}`);
    });

  const generateReport = () =>
    run(async () => {
      setReport(await api<PolicyReport>("GET", `/policies/${selected}/report?version=${version}`));
    });

  const downloadReport = () =>
    run(async () => {
      const hash = await download(`/policies/${selected}/report?format=html&version=${version}`);
      setNotice(`Report downloaded. SHA-256: ${hash}`);
    });

  // Load a policy from a local .json file into the editor. The server still
  // validates it on save, so this is a convenience, never a trust boundary.
  const importFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = ""; // let the same file be chosen again later
    if (!file) return;
    setError(null);
    setNotice("");
    if (file.size > 256 * 1024) {
      setError(new ApiError(413, "PAYLOAD_TOO_LARGE", "That file is larger than 256 KB."));
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      setText(String(reader.result));
      setNotice(`Loaded "${file.name}". Review it, then Save to validate and store it.`);
    };
    reader.onerror = () => setError(new ApiError(400, "READ_FAILED", "Could not read that file."));
    reader.readAsText(file);
  };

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
              <button className={p.id === selected ? "link active" : "link"} onClick={() => run(() => load(p.id))}>
                {p.name} <span className="muted">v{p.latestVersion}</span>
              </button>
            </li>
          ))}
        </ul>
        {canEdit && (
          <button
            onClick={() => {
              setSelected(null);
              setVersions([]);
              setVersion(null);
              setAnalysis(null);
              setSim(null);
              setHistory([]);
              setText(JSON.stringify(NEW_POLICY_TEMPLATE, null, 2));
            }}
          >
            + New policy
          </button>
        )}
      </aside>

      <section className="stack">
        <ErrorBox error={error} />
        {notice && <div className="notice">{notice}</div>}

        {/* FR-1 Rule editor */}
        <div className="card">
          <div className="row">
            <h2>1 · Rule editor</h2>
            {versions.length > 0 && (
              <select value={version ?? ""} onChange={(e) => run(() => load(selected!, Number(e.target.value)))}>
                {versions.map((v) => (
                  <option key={v.version} value={v.version}>
                    v{v.version} · {v.createdBy} · {v.createdAt}
                    {v.comment ? ` · ${v.comment}` : ""}
                  </option>
                ))}
              </select>
            )}
          </div>
          <textarea className="code" value={text} onChange={(e) => setText(e.target.value)} readOnly={!canEdit} rows={18} spellCheck={false} />
          {canEdit && (
            <div className="row wrap">
              <label className="filebtn">
                Import .json
                <input type="file" accept="application/json,.json" onChange={importFile} hidden />
              </label>
              <input placeholder="Change comment (optional)" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={200} />
              <button className="primary" onClick={save}>
                {selected ? "Save new version" : "Create policy"}
              </button>
            </div>
          )}
        </div>

        {selected && (
          <>
            {/* FR-2 + FR-3 */}
            <div className="card">
              <div className="row">
                <h2>2 · Shadow / conflict detection & least-privilege hints</h2>
                {canEdit && <button onClick={analyze}>Analyze v{version}</button>}
              </div>
              {analysis && (
                <>
                  <p className="muted">
                    {(["critical", "high", "medium", "low"] as const).map((s) => `${analysis.summary[s]} ${s}`).join(" · ")} — engine {analysis.engineVersion}
                  </p>
                  {analysis.findings.length === 0 ? (
                    <p>✅ No findings.</p>
                  ) : (
                    <table>
                      <thead>
                        <tr>
                          <th>Severity</th>
                          <th>Code</th>
                          <th>Rule</th>
                          <th>Evidence</th>
                          <th>Recommended action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {analysis.findings.map((f, i) => (
                          <tr key={i}>
                            <td>
                              <span className={`sev ${f.severity}`}>{f.severity}</span>
                            </td>
                            <td>
                              <code>{f.code}</code>
                            </td>
                            <td>
                              {f.ruleId}
                              {f.relatedRuleId && <span className="muted"> ↔ {(f.relatedRuleIds ?? [f.relatedRuleId]).join(", ")}</span>}
                            </td>
                            <td>{f.message}</td>
                            <td>{f.recommendation}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </>
              )}
            </div>

            {/* FR-4 */}
            <div className="card">
              <h2>3 · Packet simulator</h2>
              {canEdit ? (
                <div className="row wrap">
                  <select value={packet.protocol} onChange={(e) => setPacket({ ...packet, protocol: e.target.value })}>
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
              {sim && (
                <>
                  <p className={`decision ${sim.decision}`}>{sim.decision.toUpperCase()}</p>
                  <p>{sim.explanation}</p>
                  <ol className="trace">
                    {sim.trace.map((t: any) => (
                      <li key={t.ruleId} className={t.matched ? "hit" : ""}>
                        <code>{t.ruleId}</code> — {t.reason}
                      </li>
                    ))}
                  </ol>
                </>
              )}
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
                <h2>5 · Policy export</h2>
                <div className="row">
                  <button onClick={() => exportAs("json")}>Export JSON</button>
                  <button onClick={() => exportAs("iptables")}>Export iptables-style</button>
                </div>
              </div>
            )}

            {/* Sanitized analysis report */}
            {canEdit && (
              <div className="card">
                <div className="row">
                  <h2>6 · Report</h2>
                  <div className="row wrap" style={{ justifyContent: "flex-end" }}>
                    <button onClick={generateReport}>Generate report v{version}</button>
                    <button onClick={downloadReport}>Download HTML</button>
                  </div>
                </div>
                {report && (
                  <>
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
              <h2>History</h2>
              {history.length === 0 ? (
                <p className="muted">No analyses or simulations yet.</p>
              ) : (
                <table>
                  <thead>
                    <tr>
                      <th>When</th>
                      <th>Who</th>
                      <th>Kind</th>
                      <th>Version</th>
                      <th>Result</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.map((h) => (
                      <tr key={h.id}>
                        <td>{h.createdAt}</td>
                        <td>{h.createdBy}</td>
                        <td>{h.kind}</td>
                        <td>v{h.version}</td>
                        <td>
                          {h.kind === "simulation"
                            ? `${h.input.protocol} ${h.input.src} → ${h.input.dst}${h.input.dstPort ? ":" + h.input.dstPort : ""} = ${h.output.decision}`
                            : `${h.output.findings.length} findings`}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </>
        )}
      </section>
    </div>
  );
}
