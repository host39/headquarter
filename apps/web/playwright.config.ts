import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "e2e",
  workers: 1,
  outputDir: "out/browser",
  use: {
    baseURL: "http://127.0.0.1:4173",
    launchOptions: { executablePath: process.env.CHROMIUM_PATH },
    viewport: { width: 1440, height: 960 },
    actionTimeout: 5000,
  },
  webServer: {
    command: "rsbuild preview --host 127.0.0.1 --port 4173",
    url: "http://127.0.0.1:4173",
  },
});
