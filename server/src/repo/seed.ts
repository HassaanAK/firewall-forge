/**
 * Creates the three demo users and loads the sample fixtures.
 * Run with: npm run seed
 */
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { config, ROOT_DIR } from "../config.js";
import { normalizePolicy } from "../engine/index.js";
import { recordAudit } from "./audit.js";
import { openDb } from "./db.js";
import { createPolicy } from "./policies.js";
import { createUser, findUserByUsername, type Role } from "./users.js";

const db = openDb(config.dbPath);

const users: { username: string; role: Role; envVar: string }[] = [
  { username: "admin", role: "admin", envVar: "SEED_ADMIN_PASSWORD" },
  { username: "operator", role: "operator", envVar: "SEED_OPERATOR_PASSWORD" },
  { username: "viewer", role: "viewer", envVar: "SEED_VIEWER_PASSWORD" },
];

let operatorId = "";
for (const u of users) {
  const existing = findUserByUsername(db, u.username);
  if (existing) {
    console.log(`= ${u.username} already exists (${u.role})`);
    if (u.role === "operator") operatorId = existing.id;
    continue;
  }
  const password = process.env[u.envVar] || randomBytes(9).toString("base64url");
  const created = await createUser(db, u.username, password, u.role);
  if (u.role === "operator") operatorId = created.id;
  recordAudit(db, { action: "user.create", outcome: "success", target: created.id, details: { username: u.username, role: u.role, via: "seed" } });
  console.log(`+ ${u.username} (${u.role})  password: ${process.env[u.envVar] ? `[from ${u.envVar}]` : password}`);
}

const hasPolicies = db.prepare("SELECT COUNT(*) AS n FROM policies").get() as { n: number };
if (hasPolicies.n === 0) {
  for (const file of ["sample-policy.json", "flawed-policy.json"]) {
    const raw = JSON.parse(readFileSync(path.join(ROOT_DIR, "fixtures", file), "utf8"));
    const { version: v } = createPolicy(db, normalizePolicy(raw), operatorId, `Seeded from fixtures/${file}`);
    console.log(`+ policy "${v.policy.name}" (${v.policyId})`);
  }
}

console.log(`\nDatabase: ${config.dbPath}`);
console.log("Save any generated passwords now — they are not stored in plain text anywhere.");
db.close();
