import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The admin UI is served by the gateway under /admin/ and embedded in its binary.
export default defineConfig({
  base: "/admin/",
  plugins: [react()],
  build: {
    outDir: "../internal/adminui/dist",
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    proxy: { "/api": "http://localhost:8080", "/login": "http://localhost:8080" },
  },
});
