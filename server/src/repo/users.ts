import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { DB } from "./db.js";
import { hashPassword } from "./password.js";

export type Role = "admin" | "operator" | "viewer";

export interface User {
  id: string;
  username: string;
  role: Role;
}

interface UserRow extends User {
  password_hash: string;
}

export function findUserByUsername(db: DB, username: string): UserRow | undefined {
  return db.prepare("SELECT id, username, role, password_hash FROM users WHERE username = ?").get(username) as
    | UserRow
    | undefined;
}

export async function createUser(db: DB, username: string, password: string, role: Role): Promise<User> {
  const user = { id: randomUUID(), username, role };
  db.prepare("INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)").run(
    user.id,
    username,
    await hashPassword(password),
    role,
  );
  return user;
}

export function listUsers(db: DB): User[] {
  return db.prepare("SELECT id, username, role FROM users ORDER BY username").all() as User[];
}

// ---------- sessions ----------

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

export function createSession(db: DB, userId: string, ttlMinutes: number) {
  const token = randomBytes(32).toString("base64url");
  const csrfToken = randomBytes(32).toString("base64url");
  const expiresAt = Date.now() + ttlMinutes * 60_000;
  db.prepare("DELETE FROM sessions WHERE expires_at < ?").run(Date.now()); // opportunistic cleanup
  db.prepare("INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)").run(
    sha256(token),
    userId,
    csrfToken,
    expiresAt,
  );
  return { token, csrfToken, expiresAt };
}

export function getSession(db: DB, token: string): { user: User; csrfToken: string } | null {
  const row = db
    .prepare(
      `SELECT u.id, u.username, u.role, s.csrf_token, s.expires_at
       FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`,
    )
    .get(sha256(token)) as (User & { csrf_token: string; expires_at: number }) | undefined;
  if (!row || row.expires_at < Date.now()) return null;
  return { user: { id: row.id, username: row.username, role: row.role }, csrfToken: row.csrf_token };
}

export function deleteSession(db: DB, token: string): void {
  db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(sha256(token));
}
