import path from "node:path";
import { defineConfig } from "@rsbuild/core";
import { pluginReact } from "@rsbuild/plugin-react";
import { pluginPwa } from "#pwa";

// The web app calls its own origin. In development the dev server passes these on to the API.
const api = process.env.API_PROXY_TARGET || "http://localhost:3000";

export default defineConfig({
  plugins: [
    pluginReact(),
    pluginPwa({
      serverPaths: [
        "/api",
        "/health",
        "/doc",
        "/ui",
        "/.well-known",
        "/mcp",
        "/authorize",
        "/token",
        "/register",
      ],
      publicFiles: ["/theme.js"],
    }),
  ],
  html: {
    template: "index.html",
    title: "Headquarter",
    meta: {
      viewport: "width=device-width, initial-scale=1, viewport-fit=cover",
      "color-scheme": "light dark",
      description: "Devices and apps of a home lab in one place.",
      "theme-color": "#23303A",
    },
    tags: [
      // Before the first paint, so a chosen theme never flashes the other one.
      { tag: "script", attrs: { src: "/theme.js" }, head: true, append: true },
      { tag: "link", attrs: { rel: "icon", href: "/favicon.ico", sizes: "any" } },
      { tag: "link", attrs: { rel: "icon", href: "/favicon.svg", type: "image/svg+xml" } },
      { tag: "link", attrs: { rel: "apple-touch-icon", href: "/apple-touch-icon-180.png" } },
      { tag: "link", attrs: { rel: "manifest", href: "/manifest.webmanifest" } },
    ],
  },
  server: {
    port: 4000,
    proxy: { "/api": api, "/health": api },
  },
  resolve: {
    alias: {
      "@web": path.join(import.meta.dirname, "src"),
      "@contracts": path.join(import.meta.dirname, "../../packages/contracts/ts"),
    },
  },
});
