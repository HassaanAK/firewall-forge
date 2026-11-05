import { config as loadEnv } from "dotenv";
import { fileURLToPath } from "node:url";
import path from "node:path";

export const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
loadEnv({ path: path.join(ROOT_DIR, ".env") });

const int = (value: string | undefined, fallback: number) => {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : fallback;
};

export const SESSION_COOKIE = "ff_session";

export const config = {
  port: int(process.env.PORT, 4000),
  dbPath: path.resolve(ROOT_DIR, process.env.DB_PATH || "data/firewall-forge.db"),
  sessionTtlMinutes: int(process.env.SESSION_TTL_MINUTES, 60),
  maxBodyKb: int(process.env.MAX_BODY_KB, 256),
  sensitiveActionsPerMinute: int(process.env.SENSITIVE_ACTIONS_PER_MINUTE, 60),
  isProduction: process.env.NODE_ENV === "production",
};
