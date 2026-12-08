import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const uiPort = Number(env.UI_PORT || 3000);
  const apiHost = env.API_BACKEND_HOST || "api";
  const apiPort = Number(env.API_PORT || 8000);
  const proxyTarget = env.VITE_API_PROXY_TARGET || `http://${apiHost}:${apiPort}`;

  return {
    plugins: [react()],
    server: {
      host: "0.0.0.0",
      port: uiPort,
      proxy: {
        "/api": {
          target: proxyTarget,
          changeOrigin: true,
        },
        "/ws": {
          target: proxyTarget.replace(/^http/, "ws"),
          ws: true,
        },
      },
    },
    preview: {
      host: "0.0.0.0",
      port: uiPort,
    },
  };
});
