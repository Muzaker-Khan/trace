import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// In development the console is served by Vite and /api is passed through to
// the backend, so the browser sees one origin — the same as in production,
// where the backend serves the built console itself. One origin means the
// session cookie can be SameSite=Strict and no cross-origin rule is needed.
export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": { target: "http://127.0.0.1:4100", changeOrigin: false },
    },
  },
  build: {
    sourcemap: false,
    target: "es2023",
  },
});
