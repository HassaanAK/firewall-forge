import { defineConfig } from "vitest/config";

// Coverage settings live here, not as CLI flags in package.json, so the
// `src/**` glob is never touched by a shell (cmd.exe, PowerShell or sh).
// That keeps `npm run coverage` giving the same number on every OS (audit F4).
export default defineConfig({
  test: {
    coverage: {
      provider: "v8",
      include: ["src/**"],
      reporter: ["text-summary", "json-summary", "html"],
    },
  },
});
