import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { viteSingleFile } from "vite-plugin-singlefile";
export default defineConfig({
  plugins: [react(), viteSingleFile()],
  resolve: { dedupe: ["react", "react-dom", "oidc-client-ts"] },
  server: { host: "127.0.0.1", fs: { allow: [".", "../finops/src", "../function/guard/nist_rules/catalog.json", "../function/guard/advisory_catalog.json", "../function/compass_finops/search_types.json"] } },
  build: { target: "es2020" },
});
