import path from "node:path";
import { defineConfig } from "@rsbuild/core";
import { pluginReact } from "@rsbuild/plugin-react";
import { serveDemo } from "#demo/server";

export default defineConfig({
  plugins: [pluginReact()],
  html: {
    title: "Headquarter",
  },
  server: {
    port: 4000,
    setup({ server }) {
      server.middlewares.use(serveDemo());
    },
  },
  resolve: {
    alias: {
      "@web": path.join(import.meta.dirname, "src"),
      "@contracts": path.join(import.meta.dirname, "../../packages/contracts/ts"),
    },
  },
});
