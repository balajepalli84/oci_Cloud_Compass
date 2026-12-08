import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { viteSingleFile } from "vite-plugin-singlefile";
export default defineConfig({
  plugins: [react(), viteSingleFile()],
  resolve: { dedupe: ["react", "react-dom", "oidc-client-ts"] },
  server: { fs: { allow: [".."] } },
  build: { target: "es2020" },
});
