import { useEffect, useState } from "react";
import { api, ApiError } from "../api";

interface AuditEvent {
  id: number;
  at: string;
  actor_name: string | null;
  action: string;
  outcome: string;
  target: string | null;
  details: string | null;
  ip: string | null;
}

export function AdminPage() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [outcome, setOutcome] = useState("");
  const [thresholds, setThresholds] = useState({ broadPrefix: 16, widePortCount: 100 });
  const [msg, setMsg] = useState("");

  const loadAudit = async () => {
    const q = outcome ? `?outcome=${encodeURIComponent(outcome)}` : "";
    setEvents((await api<{ events: AuditEvent[] }>("GET", `/admin/audit${q}`)).events);
  };

  useEffect(() => {
    loadAudit().catch((e) => setMsg(e.message));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [outcome]);

  useEffect(() => {
    api("GET", "/admin/settings").then((r) => setThresholds(r.hintThresholds)).catch(() => {});
  }, []);

  const saveThresholds = async () => {
    // High-impact action → explicit confirmation.
    if (!window.confirm("Change analysis thresholds? This affects every future analysis and is logged.")) return;
    try {
      await api("PUT", "/admin/settings/hint-thresholds", thresholds);
      setMsg("Thresholds saved.");
      await loadAudit();
    } catch (e) {
      setMsg(e instanceof ApiError ? e.message : "Save failed");
    }
  };

  return (
    <div className="stack">
      {msg && <div className="notice">{msg}</div>}
      <div className="card">
        <h2>Least-privilege thresholds</h2>
        <div className="row wrap">
          <label>
            Broad network if prefix shorter than /
            <input type="number" min={0} max={32} value={thresholds.broadPrefix} onChange={(e) => setThresholds({ ...thresholds, broadPrefix: Number(e.target.value) })} />
          </label>
          <label>
            Wide port range if more than
            <input type="number" min={1} max={65535} value={thresholds.widePortCount} onChange={(e) => setThresholds({ ...thresholds, widePortCount: Number(e.target.value) })} />
          </label>
          <button className="primary" onClick={saveThresholds}>
            Save
          </button>
        </div>
      </div>

      <div className="card">
        <div className="row">
          <h2>Audit log</h2>
          <select value={outcome} onChange={(e) => setOutcome(e.target.value)} aria-label="Filter by outcome">
            <option value="">All outcomes</option>
            <option value="success">success</option>
            <option value="failure">failure</option>
            <option value="denied">denied</option>
          </select>
        </div>
        <table>
          <thead>
            <tr>
              <th>Time (UTC)</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Outcome</th>
              <th>Target</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {events.map((e) => (
              <tr key={e.id}>
                <td>{e.at}</td>
                <td>{e.actor_name ?? "—"}</td>
                <td>
                  <code>{e.action}</code>
                </td>
                <td>
                  <span className={`sev ${e.outcome === "success" ? "low" : "high"}`}>{e.outcome}</span>
                </td>
                <td className="muted">{e.target ?? ""}</td>
                <td className="muted small">{e.details ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
