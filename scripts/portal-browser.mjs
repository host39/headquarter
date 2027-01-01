// Exercise the built portal against controlled API responses in Chromium.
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
const parameters = (request) => new URL(request.url()).searchParams;
const isOtherAccount = (route) => route.request().headers().authorization === "Bearer other";
const session = (route) =>
  route.fulfill({
    json: { data: isOtherAccount(route) ? { ...me, displayName: "Other", role: "manager" } : me },
  });

function switchAccount(page) {
  return page.evaluate(() => {
    localStorage.setItem("headquarter.token", "other");
    dispatchEvent(new StorageEvent("storage", { key: "headquarter.token" }));
  });
}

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
    page.setDefaultTimeout(15_000);
    await page.clock.install();
    await page.route("**/api/**", (route) => {
      const { pathname } = new URL(route.request().url());
      const answer = answers[pathname];
      if (typeof answer === "function") return answer(route);
      const body = answer ?? (pathname === "/api/auth/me" ? { data: me } : undefined);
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

  // A slow report should not hide a successful one or be fetched again when Search opens.
  const slow = { ...device, id: "01900000-0000-7000-8000-000000000003", name: "slow-box" };
  const reports = new Map();
  const slowReply = Promise.withResolvers();
  const report = (box) => async (route) => {
    reports.set(box.id, (reports.get(box.id) ?? 0) + 1);
    if (box === slow) await slowReply.promise;
    await route
      .fulfill({
        json: {
          data: {
            deviceId: box.id,
            online: true,
            lastSeenAt: now,
            interval: 30,
            fields: [
              {
                id: "net.addresses",
                category: "network",
                status: "shared",
                history: "latest",
                value: [{ kind: "local", address: "192.0.2.1/24" }],
                sampledAt: now,
                stale: false,
              },
            ],
          },
        },
      })
      .catch(() => undefined);
  };
  const shared = await open({
    "/api/v1/devices": list([device, slow]),
    [`/api/v1/devices/${device.id}/telemetry`]: report(device),
    [`/api/v1/devices/${slow.id}/telemetry`]: report(slow),
  });
  await shared.goto(`${portal}/devices`);
  await shows(shared, "192.0.2.1");
  await shared
    .getByRole("button", { name: /^Search/ })
    .first()
    .click();
  await shared
    .getByRole("dialog")
    .getByText(/192\.0\.2\.1/)
    .waitFor();
  assert.equal(reports.get(device.id), 1);
  assert.equal(reports.get(slow.id), 1);

  const timedOut = shared.waitForEvent("requestfailed", {
    predicate: (request) => new URL(request.url()).pathname.includes(`/${slow.id}/telemetry`),
  });
  const healthyRefresh = shared.waitForResponse((response) =>
    new URL(response.url()).pathname.includes(`/${device.id}/telemetry`)
  );
  await shared.clock.runFor(31_000);
  await timedOut;
  await healthyRefresh;
  assert.equal(reports.get(device.id), 2);
  slowReply.resolve();

  // A failed save keeps the input. A successful retry refreshes the session and closes the form.
  let savedName = me.displayName;
  let saves = 0;
  const settings = await open({
    "/api/auth/me": (route) => {
      if (route.request().method() === "GET") {
        return route.fulfill({ json: { data: { ...me, displayName: savedName } } });
      }
      saves += 1;
      if (saves === 1) {
        return route.fulfill({
          status: 409,
          json: { error: "Try the name again.", code: "CONFLICT" },
        });
      }
      savedName = route.request().postDataJSON().displayName;
      return route.fulfill({ status: 204 });
    },
    "/api/v1/devices": list([]),
  });
  await settings.goto(`${portal}/settings/account`);
  await settings.getByRole("button", { name: "Change Name" }).click();
  const name = settings.getByRole("textbox", { name: "Name", exact: true });
  await name.fill("Ada Updated");
  const save = settings.getByRole("button", { name: "Save Changes" });
  await save.click();
  await shows(settings, "Try the name again.");
  assert.equal(await name.inputValue(), "Ada Updated");
  await save.click();
  await name.waitFor({ state: "hidden" });
  await shows(settings, "Ada Updated");
  await settings.reload();
  await shows(settings, "Ada Updated");

  const first = {
    id: "01900000-0000-7000-8000-000000000004",
    at: now,
    actorId: me.id,
    deviceId: device.id,
    action: "device.enrolled",
    details: {},
    senderName: null,
  };
  const second = { ...first, id: slow.id, action: "device.approved" };
  const refreshReply = Promise.withResolvers();
  const exportReply = Promise.withResolvers();
  let firstReads = 0;
  let exportPending = false;
  const activity = await open({
    "/api/auth/me": session,
    "/api/v1/devices": (route) =>
      route.fulfill({ json: list(isOtherAccount(route) ? [] : [device]) }),
    "/api/v1/activity": async (route) => {
      if (isOtherAccount(route)) return route.fulfill({ json: list([]) });
      const offset = Number(parameters(route.request()).get("offset"));
      if (offset > 0) {
        if (exportPending) await exportReply.promise;
        return route.fulfill({ json: { ...list([second]), total: 2 } }).catch(() => undefined);
      }
      if (++firstReads === 2) await refreshReply.promise;
      return route.fulfill({ json: { ...list([first]), total: 2 } }).catch(() => undefined);
    },
  });
  await activity.goto(`${portal}/activity`);
  await shows(activity, "Enrolled device");
  const refreshStarted = activity.waitForRequest(
    (request) => parameters(request).get("offset") === "0"
  );
  await activity.clock.runFor(31_000);
  await refreshStarted;
  await activity.getByRole("button", { name: "Show More" }).click();
  await shows(activity, "Approved device");
  refreshReply.resolve();

  // An old-account export must not continue after a new account takes over.
  let downloads = 0;
  activity.on("download", () => {
    downloads += 1;
  });
  exportPending = true;
  const secondPage = (request) => parameters(request).get("offset") === "1";
  const exportStarted = activity.waitForRequest(secondPage);
  await activity.getByRole("button", { name: "Export CSV" }).click();
  await exportStarted;
  const aborted = activity.waitForEvent("requestfailed", { predicate: secondPage });
  await switchAccount(activity);
  await aborted;
  exportReply.resolve();
  await shows(activity, "No Activity Yet");
  assert.equal(await activity.getByText("Approved device").count(), 0);
  assert.equal(downloads, 0);

  // Live logs refresh, keep the current lines during a filter change, and abort superseded reads.
  const slowFilter = Promise.withResolvers();
  const logExport = Promise.withResolvers();
  let logReads = 0;
  const logs = await open({
    "/api/auth/me": session,
    "/api/v1/apps": list([]),
    "/api/v1/devices": list([device]),
    "/api/v1/logs": async (route) => {
      const query = parameters(route.request());
      const search = query.get("search");
      if (search === "slow") await slowFilter.promise;
      if (query.get("limit") === "1000") await logExport.promise;
      const lines = isOtherAccount(route)
        ? []
        : [
            {
              time: now,
              deviceId: device.id,
              level: "info",
              source: "agent",
              name: "Headquarter",
              path: null,
              message: search ?? `Log read ${++logReads}`,
              extra: {},
            },
          ];
      return route
        .fulfill({
          json: {
            data: { status: "collecting", lines, total: lines.length, step: 60, volume: [] },
          },
        })
        .catch(() => undefined);
    },
  });
  await logs.goto(`${portal}/logs`);
  await shows(logs, "Log read 1");
  await logs.getByRole("button", { name: "Live" }).click();
  await logs.clock.runFor(3100);
  await shows(logs, "Log read 2");
  await logs.getByRole("button", { name: "Live" }).click();
  const search = logs.getByRole("searchbox", { name: "Search Logs" });
  const slowRequest = (request) => parameters(request).get("search") === "slow";
  const slowStarted = logs.waitForRequest(slowRequest);
  await search.fill("slow");
  await slowStarted;
  await shows(logs, "Log read 2");
  const filterAborted = logs.waitForEvent("requestfailed", { predicate: slowRequest });
  await search.fill("newer filter");
  await filterAborted;
  slowFilter.resolve();
  await shows(logs, "newer filter");

  logs.on("download", () => {
    downloads += 1;
  });
  const logExportRequest = (request) => parameters(request).get("limit") === "1000";
  const logExportStarted = logs.waitForRequest(logExportRequest);
  await logs.getByRole("button", { name: "Download" }).click();
  await logExportStarted;
  const logExportAborted = logs.waitForEvent("requestfailed", { predicate: logExportRequest });
  await switchAccount(logs);
  await logExportAborted;
  logExport.resolve();
  await shows(logs, "Other");
  assert.equal(downloads, 0);

  const mailStatus = {
    data: {
      needsSetup: false,
      registration: "off",
      methods: ["password", "email"],
      passwordMinLength: 12,
      passwordRecovery: true,
      emailCaptcha: false,
      administratorPasswordEnrollment: false,
      administratorMfaReset: false,
      endToEndByDefault: false,
      accessTokenChoice: false,
    },
  };
  for (const [landing, exchange] of [
    ["/sign-in/email", "/api/auth/email/verify"],
    ["/recover-password", "/api/auth/password/reset"],
  ]) {
    const linkToken = "fixture-mail-token";
    const mail = await open({
      "/api/auth/setup": mailStatus,
      "/api/auth/logout": (route) => route.fulfill({ status: 204 }),
      [exchange]: (route) =>
        route.fulfill({
          status: 400,
          json: { error: "Fixture exchange completed.", code: "INVALID_CODE" },
        }),
    });
    await mail.goto(`${portal}${landing}#token=${linkToken}`);
    await shows(mail, "Sign out of the current account to continue.");
    assert.equal(new URL(mail.url()).hash, "");
    await mail.getByRole("button", { name: "Sign Out", exact: true }).click();
    const exchangeRequest = mail.waitForRequest(
      (request) => new URL(request.url()).pathname === exchange
    );
    await mail.getByRole("button", { name: "Continue", exact: true }).click();
    const request = await exchangeRequest;
    assert.equal(request.headers().authorization, undefined);
    assert.deepEqual(request.postDataJSON(), { token: linkToken });
    await shows(mail, "Fixture exchange completed.");
    await mail.getByRole("button", { name: "Request An Email" }).click();
    assert.equal(await mail.getByRole("button", { name: "Continue", exact: true }).count(), 0);
  }
  console.log("Both email links survive the required sign-out and exchange without a bearer.");

  console.log(
    "The portal preserves loading, refresh, shared reports, saves, paging and account isolation."
  );
} finally {
  await browser.close();
  server.close();
}
