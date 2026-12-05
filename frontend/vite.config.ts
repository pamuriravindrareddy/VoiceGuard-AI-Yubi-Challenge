import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    // Bind IPv4 explicitly: on Node 17+ "localhost" may resolve to ::1 only, which makes
    // http://127.0.0.1:5173 (an allowed CORS origin) unreachable. Browsers still reach
    // http://localhost:5173 via IPv4 fallback, matching uvicorn's default 127.0.0.1 bind.
    host: "127.0.0.1",
    strictPort: true,
  },
});
