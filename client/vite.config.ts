import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// In development the browser talks to Vite (5173), which forwards /api to the Express server.
// Same origin for the browser → SameSite=Strict cookies work without CORS.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: { "/api": "http://127.0.0.1:4000" },
  },
});
