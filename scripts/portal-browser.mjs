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

  // Firewall data stays on the active device and is cleared by denial or disconnect.
  const deviceApi = `/api/v1/devices/${device.id}`;
  const devicePage = `${portal}/devices/${device.id}`;
  const linux = { ...device, name: "workstation", platform: "linux" };
  const status = { state: "available", status: { on: true, enforcing: true, statusRevision: "1" } };
  const target = { kind: "container", id: "container-1" };
  const policy = {
    revisions: { rulesRevision: "2", statusRevision: "1", inventoryRevision: null },
    policyVersion: 1,
    savedPolicyVersion: 2,
    rules: [
      { target, savedMode: "block", effectiveMode: "allow", coverage: "active", pending: true },
    ],
    workloads: [
      {
        target,
        displayName: "Backup Worker",
        runtime: "docker",
        instance: null,
        ownerUid: null,
        incarnation: null,
        coverage: "active",
        reason: null,
      },
    ],
  };
  const firewallAnswers = { [deviceApi]: { data: linux } };
  const firewall = await open(firewallAnswers);
  const calls = [];
  let denied = false;
  let timeoutOperation;
  await firewall.route("**/firewall/*", (route) => {
    const request = route.request();
    assert.equal(request.method(), "POST");
    const { pathname, search } = new URL(request.url());
    const operation = pathname.split("/").at(-1);
    calls.push(operation + search);
    if (operation === timeoutOperation) {
      return route.fulfill({ json: { data: { state: "timedOut" } } });
    }
    if (operation === "status") return route.fulfill({ json: { data: status } });
    if (calls.length === 2) {
      return route.fulfill({ json: { data: { state: "unavailable" } } });
    }
    return denied
      ? route.fulfill({ status: 403, json: { error: "Denied", code: "FORBIDDEN" } })
      : route.fulfill({ json: { data: { state: "available", policy } } });
  });

  await firewall.setViewportSize({ width: 1440, height: 900 });
  await firewall.goto(devicePage);
  await shows(firewall, "Enforcing");
  assert.deepEqual(calls, ["status"]);
  calls.length = 0;
  await firewall.getByRole("link", { name: "Open Firewall", exact: true }).click();
  await shows(firewall, "Backup Worker");
  await shows(firewall, "Enforcing");
  await shows(firewall, "Saved Block");
  await shows(firewall, "Effective Allow");
  await shows(firewall, "Pending");
  assert.deepEqual(calls, ["status", "policy", "policy"]);

  await firewall.setViewportSize({ width: 390, height: 844 });
  assert.equal(await firewall.evaluate(() => document.documentElement.scrollWidth), 390);
  const refresh = firewall.getByRole("button", { name: "Refresh" });
  const timedOut = "The live firewall request timed out. Refresh to try again.";
  timeoutOperation = "status";
  let before = calls.length;
  await refresh.click();
  await shows(firewall, timedOut);
  assert.deepEqual(calls.slice(before), ["status?refresh=true"]);
  await firewall.getByText("Backup Worker").waitFor({ state: "detached" });

  timeoutOperation = "policy";
  before = calls.length;
  await refresh.click();
  await shows(firewall, timedOut);
  assert.deepEqual(calls.slice(before), ["status?refresh=true", "policy?refresh=true"]);
  await shows(firewall, "Enforcing");

  timeoutOperation = undefined;
  denied = true;
  await refresh.focus();
  await refresh.press("Enter");
  await shows(firewall, "You don’t have access to this firewall information.");
  await firewall.getByText("Backup Worker").waitFor({ state: "detached" });
  assert.deepEqual(calls.slice(-2), ["status?refresh=true", "policy?refresh=true"]);

  denied = false;
  await refresh.click();
  await shows(firewall, "Backup Worker");
  firewallAnswers[deviceApi] = { data: { ...linux, online: false } };
  await firewall.clock.runFor(31_000);
  await shows(firewall, /Device offline. Firewall rules and network activity/);
  await firewall.getByText("Backup Worker").waitFor({ state: "detached" });

  firewallAnswers[deviceApi] = { data: linux };
  await firewall.clock.runFor(31_000);
  await shows(firewall, "Backup Worker");
  assert.deepEqual(calls.slice(-2), ["status", "policy"]);
  const activityCalls = [];
  let activityDenied = false;
  let leakDestination = false;
  const trafficRow = (id, name, last) => ({
    id,
    first: last,
    last,
    count: 1,
    kind: "allowed",
    target: { kind: "container", id: name },
  });
  const retained = trafficRow("retained", "Retained Job", 100);
  const recent = trafficRow("recent", "Recent Job", 300);
  const newest = trafficRow("newest", "Live Job", 400);
  let receiptSequence = 0;
  const activityLeases = new Map();
  const rotateReceipt = (hasOlder) => {
    const bytes = Buffer.alloc(16);
    bytes.writeUInt32BE(++receiptSequence);
    const receipt = bytes.toString("base64url");
    activityLeases.set(receipt, hasOlder);
    return receipt;
  };
  await firewall.route("**/firewall/activity", (route) => {
    assert.equal(route.request().method(), "POST");
    assert.equal(new URL(route.request().url()).search, "");
    const { query, receipt: inputReceipt } = route.request().postDataJSON();
    activityCalls.push(query);
    const withResult = (receipt, result) => route.fulfill({ json: { data: { receipt, result } } });
    if (query.op === "start") {
      assert.equal(query.projection, "redacted");
      assert.equal(inputReceipt, undefined);
      return withResult(rotateReceipt(true), {
        state: "page",
        activity: {
          generation: "initial",
          entries: leakDestination ? [{ ...recent, domain: "private.example" }] : [recent],
          has_older: true,
          can_read_changes: true,
        },
      });
    }
    const hasOlder = activityLeases.get(inputReceipt);
    assert.ok(activityLeases.delete(inputReceipt), "the previous receipt is consumed exactly once");
    if (query.op === "close") return withResult(null, { state: "closed" });
    if (activityDenied) {
      return route.fulfill({ status: 403, json: { error: "Denied", code: "FORBIDDEN" } });
    }
    if (query.op === "incremental") {
      assert.equal(hasOlder, false, "the Hub only allows increments after paging is complete");
      return withResult(rotateReceipt(false), {
        state: "changes",
        activity: {
          generation: "initial",
          upserts: [newest],
          deleted: ["recent"],
          has_more: false,
        },
      });
    }
    assert.equal(query.op, "older_page");
    assert.equal(hasOlder, true);
    return withResult(rotateReceipt(false), {
      state: "page",
      activity: {
        generation: "initial",
        entries: [retained, recent],
        has_older: false,
        can_read_changes: false,
      },
    });
  });

  await firewall.setViewportSize({ width: 1440, height: 900 });
  await firewall.getByRole("button", { name: "View Activity" }).click();
  await shows(firewall, "Recent Job");
  assert.equal(await firewall.evaluate(() => document.documentElement.scrollWidth), 1440);
  await firewall.setViewportSize({ width: 390, height: 844 });
  await firewall.clock.runFor(12_100);
  assert.deepEqual(
    activityCalls.map(({ op }) => op),
    ["start"]
  );
  await firewall.getByRole("button", { name: "Load Older Activity" }).click();
  await shows(firewall, "Retained Job");
  await firewall.clock.runFor(12_100);
  await shows(firewall, "Live Job");
  await firewall.getByText("Recent Job").waitFor({ state: "detached" });
  assert.equal(await firewall.evaluate(() => document.documentElement.scrollWidth), 390);

  const search = firewall.getByRole("searchbox", { name: "Search Activity" });
  await search.fill("backup");
  await firewall.getByRole("combobox", { name: "Event Type" }).selectOption("blocked");
  await firewall.getByRole("button", { name: "Apply Filters" }).click();
  await shows(firewall, "Recent Job");
  assert.deepEqual(activityCalls.at(-1).filter, { search: "backup", kind: "blocked" });
  assert.equal(await firewall.getByText("Retained Job").count(), 0);

  await firewall.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "hidden" });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await firewall.getByText("Recent Job").waitFor({ state: "detached" });
  await firewall.clock.runFor(24_100);
  assert.equal(activityCalls.at(-1).op, "close");
  await firewall.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await shows(firewall, "Recent Job");
  activityDenied = true;
  await firewall.getByRole("button", { name: "Load Older Activity" }).click();
  await shows(firewall, "You don’t have access to firewall activity.");
  await firewall.getByText("Recent Job").waitFor({ state: "detached" });

  activityDenied = false;
  leakDestination = true;
  await firewall.getByRole("button", { name: "Refresh Activity" }).click();
  await shows(firewall, /The device did not return firewall activity/);
  assert.equal(await firewall.getByText("private.example").count(), 0);

  leakDestination = false;
  await firewall.getByRole("button", { name: "Refresh Activity" }).click();
  await shows(firewall, "Recent Job");
  await firewall.clock.runFor(45_100);
  await shows(firewall, /This traffic view expired or access changed/);
  await firewall.getByText("Recent Job").waitFor({ state: "detached" });
  await firewall.getByRole("button", { name: "Refresh Activity" }).click();
  await shows(firewall, "Recent Job");
  firewallAnswers[deviceApi] = { data: { ...linux, online: false } };
  await firewall.clock.runFor(31_000);
  await shows(firewall, /Device offline. Firewall rules and network activity/);
  await firewall.getByText("Recent Job").waitFor({ state: "detached" });
  console.log(
    "Firewall Activity passed filtering, older pages, live updates, and data purge checks."
  );

  console.log("Linux Firewall passed desktop and mobile layouts, refresh, denial, and reconnect.");

  // Rule preview must use the live rules revision and exact verified container binding.
  const previewAnswers = { [deviceApi]: { data: { ...linux, firewallPreview: true } } };
  const previewPage = await open(previewAnswers);
  const names = { bound: "Verified Worker", unbound: "Unbound Worker" };
  const unbound = { kind: "container", id: "container-unbound" };
  const bound = { kind: "container", id: "container-\u202e7" };
  const revision = "rules:preview:\u202e7";
  const incarnation = "instance:worker:\u202e7";
  const previewPolicy = {
    ...policy,
    revisions: { ...policy.revisions, rulesRevision: revision, inventoryRevision: "inventory:7" },
    rules: [
      {
        ...policy.rules[0],
        target: bound,
        coverage: "unsupported",
        effectiveMode: null,
        pending: false,
        reason: "firstPacketUnverified",
      },
      {
        target: unbound,
        coverage: "offline",
        savedMode: "block",
        effectiveMode: null,
        pending: false,
      },
    ],
    workloads: [
      {
        ...policy.workloads[0],
        target: bound,
        displayName: names.bound,
        instance: "docker:worker",
        ownerUid: 0,
        incarnation,
        coverage: "unsupported",
        reason: "firstPacketUnverified",
      },
      {
        ...policy.workloads[0],
        target: unbound,
        displayName: names.unbound,
        instance: "docker:unbound",
        ownerUid: 0,
        coverage: "offline",
        reason: "unbound",
      },
    ],
  };
  await previewPage.route("**/firewall/status*", (route) =>
    route.fulfill({ json: { data: status } })
  );
  let policyReloads = 0;
  await previewPage.route(
    (url) => url.pathname === `${deviceApi}/firewall/policy`,
    (route) => {
      if (new URL(route.request().url()).searchParams.get("refresh") === "true") policyReloads += 1;
      return route.fulfill({ json: { data: { state: "available", policy: previewPolicy } } });
    }
  );

  const previews = [];
  let previewOutcome = { state: "available", preview: { can_activate: true } };
  let holdPreview;
  let previewProblem;
  await previewPage.route("**/firewall/policy/preview", async (route) => {
    assert.equal(route.request().method(), "POST");
    assert.equal(new URL(route.request().url()).search, "");
    previews.push(route.request().postDataJSON());
    if (holdPreview) await holdPreview.promise;
    if (previewProblem) {
      return route.fulfill({
        status: 422,
        json: { error: "Preview eligibility changed.", code: previewProblem },
      });
    }
    await route.fulfill({ json: { data: previewOutcome } }).catch(() => undefined);
  });

  await previewPage.setViewportSize({ width: 1440, height: 900 });
  await previewPage.goto(`${devicePage}/firewall`);
  await shows(previewPage, names.bound);
  await shows(previewPage, names.unbound);
  assert.equal(
    await previewPage.getByRole("button", { name: /Preview Rule for Unbound Worker/ }).count(),
    0
  );
  const openPreview = previewPage.getByRole("button", { name: `Preview Rule for ${names.bound}` });
  const dialog = previewPage.getByRole("dialog", { name: "Preview Rule" });
  await openPreview.focus();
  await previewPage.keyboard.press("Enter");
  await dialog.getByLabel("Mode", { exact: true }).selectOption("limit");
  await dialog
    .getByLabel("Sites", { exact: true })
    .fill(["example.com", "updates.example.com"].join("\n"));
  await dialog.getByRole("button", { name: "Preview", exact: true }).click();
  await shows(previewPage, "This rule can activate.");
  assert.deepEqual(previews, [
    {
      target: bound,
      expected_revision: revision,
      expected_incarnation: incarnation,
      rule: { mode: "limit", sites: ["example.com", "updates.example.com"] },
    },
  ]);

  await previewPage.setViewportSize({ width: 390, height: 844 });
  assert.equal(await previewPage.evaluate(() => document.documentElement.scrollWidth), 390);
  previewOutcome = { state: "stale_revision" };
  await dialog.getByLabel("Mode", { exact: true }).selectOption("allow");
  await dialog.getByRole("button", { name: "Preview", exact: true }).click();
  await dialog.getByRole("button", { name: "Reload Rules", exact: true }).click();
  await dialog.waitFor({ state: "detached" });
  await openPreview.waitFor();
  assert.equal(policyReloads, 1);
  assert.deepEqual(previews.at(-1).rule, { mode: "allow", sites: [] });

  await openPreview.click();
  previewProblem = "DEVICE_STATE";
  await dialog.getByLabel("Mode", { exact: true }).selectOption("except");
  await dialog.getByLabel("Sites", { exact: true }).fill("private.example");
  await dialog.getByRole("button", { name: "Preview", exact: true }).click();
  await shows(
    previewPage,
    "Your access to preview firewall rules ended. Reload the current rules."
  );
  assert.equal(await dialog.getByLabel("Sites", { exact: true }).count(), 0);
  await dialog.getByRole("button", { name: "Reload Rules", exact: true }).click();
  await dialog.waitFor({ state: "detached" });
  await openPreview.waitFor();
  assert.equal(policyReloads, 2);

  previewProblem = undefined;
  await openPreview.click();
  previewOutcome = { state: "available", preview: { can_activate: true } };
  holdPreview = Promise.withResolvers();
  await dialog.getByLabel("Mode", { exact: true }).selectOption("block");
  const inFlight = previewPage.waitForRequest("**/firewall/policy/preview");
  await dialog.getByRole("button", { name: "Preview", exact: true }).click();
  await inFlight;
  delete previewAnswers[deviceApi];
  await previewPage.clock.runFor(31_000);
  await dialog.waitFor({ state: "detached" });
  holdPreview.resolve();
  await openPreview.waitFor({ state: "detached" });
  assert.deepEqual(previews.at(-1).rule, { mode: "block", sites: [] });
  console.log("Firewall preview passed revision, incarnation, keyboard, and access-loss checks.");

  console.log("The portal shows no good news without an answer.");
} finally {
  await browser.close();
  server.close();
}
