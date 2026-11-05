import { createHash, randomUUID } from "node:crypto";
import type { Policy } from "../engine/index.js";
import type { DB } from "./db.js";

export interface PolicySummary {
  id: string;
  name: string;
  latestVersion: number;
  updatedAt: string;
}

export interface PolicyVersion {
  policyId: string;
  version: number;
  policy: Policy;
  sha256: string;
  comment: string | null;
  createdBy: string;
  createdAt: string;
}

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

export function listPolicies(db: DB): PolicySummary[] {
  return db
    .prepare(
      `SELECT p.id, p.name, MAX(v.version) AS latestVersion, MAX(v.created_at) AS updatedAt
       FROM policies p JOIN policy_versions v ON v.policy_id = p.id
       GROUP BY p.id ORDER BY updatedAt DESC`,
    )
    .all() as PolicySummary[];
}

/**
 * Creates a policy unless one whose latest version has an identical body already
 * exists (handles repeated submission without creating duplicate policies).
 */
export function createPolicy(
  db: DB,
  policy: Policy,
  userId: string,
  comment?: string,
): { version: PolicyVersion; unchanged: boolean } {
  const id = randomUUID();
  return db.transaction(() => {
    const existing = db
      .prepare(
        `SELECT v.policy_id AS policyId FROM policy_versions v
         WHERE v.body_sha256 = ?
           AND v.version = (SELECT MAX(version) FROM policy_versions WHERE policy_id = v.policy_id)
         LIMIT 1`,
      )
      .get(sha256(JSON.stringify(policy))) as { policyId: string } | undefined;
    if (existing) return { version: getVersion(db, existing.policyId)!, unchanged: true };

    db.prepare("INSERT INTO policies (id, name, created_by) VALUES (?, ?, ?)").run(id, policy.name, userId);
    return { version: insertVersion(db, id, 1, policy, userId, comment), unchanged: false };
  })();
}

/**
 * Adds a version unless the body is identical to the latest one
 * (handles repeated submission without creating duplicate versions).
 */
export function addVersion(
  db: DB,
  policyId: string,
  policy: Policy,
  userId: string,
  comment?: string,
): { version: PolicyVersion; unchanged: boolean } | null {
  return db.transaction(() => {
    const latest = getVersion(db, policyId);
    if (!latest) return null;
    if (latest.sha256 === sha256(JSON.stringify(policy))) return { version: latest, unchanged: true };
    db.prepare("UPDATE policies SET name = ? WHERE id = ?").run(policy.name, policyId);
    return { version: insertVersion(db, policyId, latest.version + 1, policy, userId, comment), unchanged: false };
  })();
}

function insertVersion(db: DB, policyId: string, version: number, policy: Policy, userId: string, comment?: string) {
  const body = JSON.stringify(policy);
  db.prepare(
    `INSERT INTO policy_versions (policy_id, version, body, body_sha256, comment, created_by)
     VALUES (?, ?, ?, ?, ?, ?)`,
  ).run(policyId, version, body, sha256(body), comment ?? null, userId);
  return getVersion(db, policyId, version)!;
}

/** Gets a specific version, or the latest when `version` is omitted. */
export function getVersion(db: DB, policyId: string, version?: number): PolicyVersion | null {
  const row = db
    .prepare(
      `SELECT policy_id, version, body, body_sha256, comment, created_by, created_at FROM policy_versions
       WHERE policy_id = ? ${version ? "AND version = ?" : ""} ORDER BY version DESC LIMIT 1`,
    )
    .get(...(version ? [policyId, version] : [policyId])) as
    | { policy_id: string; version: number; body: string; body_sha256: string; comment: string | null; created_by: string; created_at: string }
    | undefined;
  if (!row) return null;
  return {
    policyId: row.policy_id,
    version: row.version,
    policy: JSON.parse(row.body),
    sha256: row.body_sha256,
    comment: row.comment,
    createdBy: row.created_by,
    createdAt: row.created_at,
  };
}

export function listVersions(db: DB, policyId: string) {
  return db
    .prepare(
      `SELECT v.version, v.comment, v.created_at AS createdAt, u.username AS createdBy, v.body_sha256 AS sha256
       FROM policy_versions v JOIN users u ON u.id = v.created_by
       WHERE v.policy_id = ? ORDER BY v.version DESC`,
    )
    .all(policyId);
}

// ---------- stored results (history) ----------

export function saveResult(
  db: DB,
  r: { policyId: string; version: number; kind: "analysis" | "simulation"; input?: unknown; output: unknown; engineVersion: string; userId: string },
): string {
  const id = randomUUID();
  db.prepare(
    `INSERT INTO results (id, policy_id, version, kind, input, output, engine_version, created_by)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(id, r.policyId, r.version, r.kind, r.input === undefined ? null : JSON.stringify(r.input), JSON.stringify(r.output), r.engineVersion, r.userId);
  return id;
}

export function listResults(db: DB, policyId: string, limit = 50) {
  const rows = db
    .prepare(
      `SELECT r.id, r.version, r.kind, r.input, r.output, r.engine_version AS engineVersion,
              r.created_at AS createdAt, u.username AS createdBy
       FROM results r JOIN users u ON u.id = r.created_by
       WHERE r.policy_id = ? ORDER BY r.created_at DESC, r.rowid DESC LIMIT ?`,
    )
    .all(policyId, limit) as { input: string | null; output: string }[];
  return rows.map((r) => ({ ...r, input: r.input ? JSON.parse(r.input) : null, output: JSON.parse(r.output) }));
}

// ---------- settings ----------

export function getSetting<T>(db: DB, key: string, fallback: T): T {
  const row = db.prepare("SELECT value FROM settings WHERE key = ?").get(key) as { value: string } | undefined;
  return row ? (JSON.parse(row.value) as T) : fallback;
}

export function setSetting(db: DB, key: string, value: unknown): void {
  db.prepare("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(
    key,
    JSON.stringify(value),
  );
}
