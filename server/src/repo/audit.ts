/**
 * Append-only audit trail. Callers pass only what a reviewer needs —
 * never passwords, session tokens, or full policy bodies.
 */
import type { DB } from "./db.js";

export type AuditOutcome = "success" | "failure" | "denied";

export interface AuditEvent {
  actorId?: string | null;
  actorName?: string | null;
  action: string;
  outcome: AuditOutcome;
  target?: string | null;
  details?: Record<string, unknown>;
  ip?: string | null;
}

const SECRET_KEYS = /pass(word)?|token|secret|cookie|authorization/i;

function redact(details: Record<string, unknown> | undefined): string | null {
  if (!details) return null;
  return JSON.stringify(details, (key, value) => (key && SECRET_KEYS.test(key) ? "[REDACTED]" : value));
}

export function recordAudit(db: DB, e: AuditEvent): void {
  db.prepare(
    `INSERT INTO audit_events (actor_id, actor_name, action, outcome, target, details, ip)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).run(e.actorId ?? null, e.actorName ?? null, e.action, e.outcome, e.target ?? null, redact(e.details), e.ip ?? null);
}

export interface AuditQuery {
  action?: string;
  outcome?: AuditOutcome;
  limit: number;
}

export function listAudit(db: DB, q: AuditQuery) {
  const where: string[] = [];
  const params: unknown[] = [];
  if (q.action) {
    where.push("action = ?");
    params.push(q.action);
  }
  if (q.outcome) {
    where.push("outcome = ?");
    params.push(q.outcome);
  }
  const sql = `SELECT * FROM audit_events ${where.length ? "WHERE " + where.join(" AND ") : ""} ORDER BY id DESC LIMIT ?`;
  return db.prepare(sql).all(...params, q.limit);
}
