import { createApp } from "./app.js";
import { config } from "./config.js";
import { openDb } from "./repo/db.js";

const db = openDb(config.dbPath);
const app = createApp(db);

const server = app.listen(config.port, "127.0.0.1", () => {
  console.log(`Firewall Forge API listening on http://127.0.0.1:${config.port}`);
  console.log(`Database: ${config.dbPath}`);
});

// Close cleanly so SQLite flushes its WAL (supports "recovery after restart").
for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    server.close(() => {
      db.close();
      process.exit(0);
    });
  });
}
