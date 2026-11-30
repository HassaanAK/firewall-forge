import { defineConfig } from "vitest/config";

// Coverage settings live here, not as CLI flags in package.json, so the
// `src/**` glob is never touched by a shell (cmd.exe, PowerShell or sh).
// That keeps `npm run coverage` giving the same number on every OS (audit F4).
export default defineConfig({
  test: {
    // Run test files one at a time. Several suites drive the real HTTP API through supertest while doing
    // CPU-bound engine work; running every file in parallel oversubscribes a 2–4 core laptop and can
    // starve a request's event loop until its socket resets (seen as ADV-14 "read ECONNRESET"). Serial
    // execution keeps `npm test` reproducible on modest hardware, at a negligible wall-clock cost here.
    fileParallelism: false,
    coverage: {
      provider: "v8",
      include: ["src/**"],
      reporter: ["text-summary", "json-summary", "html"],
    },
  },
});
