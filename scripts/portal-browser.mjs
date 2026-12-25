// The portal with a hub that answers with errors, in a real browser: a missing or old answer must
// not look like good news. It serves the built web app and fakes the API, so it needs no hub.
//
//   pnpm --filter @headquarter/web build && node scripts/portal-browser.mjs
//
// CHROME_BIN names a Chromium other than the installed Google Chrome.

import assert from "node:assert/strict";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import path from "node:path";
import { chromium } from "playwright-core";

const dist = path.join(import.meta.dirname, "../apps/web/dist");
const TYPES = { ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml" };

const server = createServer(async (request, response) => {
  const file = path.join(dist, path.normalize(new URL(request.url, "http://portal").pathname));
  const asset = path.extname(file);
  const body = await readFile(asset ? file : path.join(dist, "index.html")).catch(() => undefined);
  if (body === undefined) {
    response.writeHead(404).end();
    return;
  }
  response.writeHead(200, { "Content-Type": TYPES[asset] ?? "text/html" }).end(body);
});
server.listen(0, "127.0.0.1");
await once(server, "listening");
const portal = `http://127.0.0.1:${server.address().port}`;

const now = new Date().toISOString();
const me = {
  id: "01900000-0000-7000-8000-000000000001",
  username: "ada",
  displayName: "Ada",
  role: "administrator",
  disabled: false,
  pending: false,
  createdAt: now,
  updatedAt: now,
};
const device = {
  id: "01900000-0000-7000-8000-000000000002",
  name: "attic-box",
  platform: "openwrt",
  state: "active",
  ownerId: me.id,
  readOnly: false,
  replaces: null,
  createdAt: now,
  updatedAt: now,
  lastSeenAt: now,
  online: true,
  approvedAt: now,
  archivedAt: null,
  details: {
    hostname: "attic-box",
    agentVersion: "0.1.0",
    // The hub holds no release, so it does not know.
    needsUpdate: null,
    address: null,
    fingerprint: "00",
    keyRotationRequestedAt: null,
    keyConflictAt: null,
    background: null,
  },
};
const list = (items) => ({ items, total: items.length, page: 1, limit: 100 });

/** Good news that must not show without an answer to back it. */
const GOOD = /Nothing Needs Attention|All up to date|Every Agent Is Up To Date|No Changes Yet/;

const browser = await chromium.launch(
  process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: "chrome" }
);
try {
  /** A signed-in page whose hub answers only the paths of `answers`. */
  const open = async (answers) => {
    const context = await browser.newContext({ serviceWorkers: "block" });
    await context.addInitScript(() => localStorage.setItem("headquarter.token", "test"));
    const page = await context.newPage();
    await page.clock.install();
    await page.route("**/api/**", (route) => {
      const { pathname } = new URL(route.request().url());
      const body = pathname === "/api/auth/me" ? { data: me } : answers[pathname];
      return body === undefined
        ? route.fulfill({ status: 500, json: { error: "Broken for the test.", code: "INTERNAL" } })
        : route.fulfill({ json: body });
    });
    return page;
  };
  const shows = (page, text) => page.getByText(text).first().waitFor({ timeout: 20_000 });
  const hidesGoodNews = async (page) => {
    assert.equal(await page.getByText(GOOD).count(), 0, await page.locator("main").innerText());
  };

  // Nothing but the account answers.
  const down = await open({});
  for (const address of ["/", "/settings/updates", "/devices"]) {
    await down.goto(`${portal}${address}`);
    await shows(down, "Broken for the test.");
    await hidesGoodNews(down);
  }

  // Devices answer; Activity and reports do not, and no release was imported.
  const answers = { "/api/v1/devices": list([device]), "/api/v1/releases": list([]) };
  const partly = await open(answers);
  await partly.goto(`${portal}/`);
  await shows(partly, /This list may be incomplete/);
  await shows(partly, "No release on the hub");
  await hidesGoodNews(partly);
  await partly.goto(`${portal}/settings/updates`);
  await shows(partly, "Unknown Until A Release Is On This Hub");
  await hidesGoodNews(partly);

  // The hub stops answering: the screens keep what they have and say how old it is.
  await partly.goto(`${portal}/devices`);
  await shows(partly, "attic-box");
  delete answers["/api/v1/devices"];
  await partly.clock.runFor("03:00");
  await shows(partly, /Last updated 3 min ago/);

  console.log("The portal shows no good news without an answer.");
} finally {
  await browser.close();
  server.close();
}
