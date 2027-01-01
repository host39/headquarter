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

  // Firewall data stays on the active device and is cleared by denial or disconnect.
  const deviceApi = `/api/v1/devices/${device.id}`;
  const devicePage = `${portal}/devices/${device.id}`;
  const unconfigured = { ...device, name: "workstation", platform: "linux" };
  const linux = {
    ...unconfigured,
    palladium: { browserUrl: null, policy: true, policyDestinations: false, activity: true },
  };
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
  const policies = new Map([[device.id, policy]]);
  const firewallAnswers = { [deviceApi]: { data: unconfigured } };
  const firewall = await open(firewallAnswers);
  const calls = [];
  let denied = false;
  let firewallAvailability;
  let timeoutOperation;
  await firewall.route("**/firewall/*", (route) => {
    const request = route.request();
    assert.equal(request.method(), "POST");
    const { pathname, search, searchParams } = new URL(request.url());
    const operation = pathname.split("/").at(-1);
    calls.push(operation + search);
    if (operation === timeoutOperation) {
      return route.fulfill({ json: { data: { state: "timedOut" } } });
    }
    if (operation === "status") {
      return route.fulfill({
        json: { data: firewallAvailability ? { state: firewallAvailability } : status },
      });
    }
    if (calls.length === 2) {
      return route.fulfill({ json: { data: { state: "unavailable" } } });
    }
    if (denied) {
      return route.fulfill({ status: 403, json: { error: "Denied", code: "FORBIDDEN" } });
    }
    const currentPolicy = policies.get(pathname.split("/")[4]);
    assert.ok(currentPolicy, "each device policy request matches a fixture");
    const result =
      searchParams.get("withDestinations") === "true"
        ? {
            ...currentPolicy,
            withDestinations: true,
            rules: currentPolicy.rules.map((rule) => ({
              ...rule,
              destinations: {
                savedSites: [`${rule.target.id}.private.example`],
                effectiveSites: [],
                savedNetworks: { wifi: true, mobile: false },
                savedSkipExit: null,
              },
            })),
          }
        : currentPolicy;
    return route.fulfill({ json: { data: { state: "available", policy: result } } });
  });

  await firewall.setViewportSize({ width: 1440, height: 900 });
  await firewall.goto(devicePage);
  await shows(firewall, "workstation");
  assert.equal(await firewall.getByRole("link", { name: "Firewall", exact: true }).count(), 0);
  assert.equal(await firewall.getByRole("link", { name: "Open Palladium" }).count(), 0);
  assert.deepEqual(calls, []);
  firewallAnswers[deviceApi] = { data: linux };
  await firewall.clock.runFor(31_000);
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
  const scopedCalls = [];
  let resetScope = false;
  let scopedBatches = 0;
  const scopedResponse = (query, inputReceipt, container, withResult) => {
    assert.deepEqual(container, {
      targetId: "container-2",
      runtime: "podman",
      instance: "podman-user",
      ownerUid: 1001,
      incarnation: "current-podman",
    });
    scopedCalls.push(query.op);
    if (query.op === "start") {
      assert.equal(inputReceipt, undefined);
      assert.equal(query.projection, "redacted");
      if (resetScope) return withResult(null, { state: "cursor_reset" });
      return withResult(rotateReceipt(true), {
        state: "page",
        activity: { generation: "scoped", entries: [], has_older: true, can_read_changes: true },
      });
    }
    const hadOlder = activityLeases.get(inputReceipt);
    assert.ok(activityLeases.delete(inputReceipt));
    if (query.op === "close") return withResult(null, { state: "closed" });
    if (query.op === "incremental") {
      assert.equal(hadOlder, false);
      scopedBatches += 1;
      const activity =
        scopedBatches === 1
          ? { generation: "scoped", upserts: [], deleted: [], has_more: true }
          : {
              generation: "scoped",
              upserts: [
                {
                  ...trafficRow("scoped-live", "container-2", 140),
                  count: 9,
                  incarnation: "current-podman",
                },
                {
                  ...trafficRow("foreign-live", "foreign-container", 140),
                  count: 8,
                  incarnation: "current-podman",
                },
              ],
              deleted: ["scoped-row", "unseen"],
              has_more: false,
            };
      return withResult(rotateReceipt(false), { state: "changes", activity });
    }
    assert.equal(query.op, "older_page");
    assert.equal(hadOlder, true);
    return withResult(rotateReceipt(false), {
      state: "page",
      activity: {
        generation: "scoped",
        entries: [
          {
            ...trafficRow("scoped-row", "container-2", 100),
            count: 3,
            incarnation: "current-podman",
          },
          {
            ...trafficRow("foreign-row", "foreign-container", 100),
            incarnation: "current-podman",
          },
        ],
        has_older: false,
        can_read_changes: false,
      },
    });
  };
  await firewall.route("**/firewall/activity", (route) => {
    assert.equal(route.request().method(), "POST");
    assert.equal(new URL(route.request().url()).search, "");
    const { query, receipt: inputReceipt, container } = route.request().postDataJSON();
    const withResult = (receipt, result) => route.fulfill({ json: { data: { receipt, result } } });
    if (container) return scopedResponse(query, inputReceipt, container, withResult);
    activityCalls.push(query);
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

  const externalUrl = "https://firewall-one.example/palladium/deploy/";
  const externalRequests = [];
  await firewall.context().route("https://firewall-one.example/**", (route) => {
    externalRequests.push({ url: route.request().url(), headers: route.request().headers() });
    return route.fulfill({ contentType: "text/html", body: "<h1>Palladium sign-in fixture</h1>" });
  });
  firewallAvailability = "unsupportedAgent";
  const linked = { ...linux, palladium: { ...linux.palladium, browserUrl: externalUrl } };
  firewallAnswers[deviceApi] = { data: linked };
  await firewall.clock.runFor(31_000);
  await shows(firewall, "This device Agent does not support live firewall reads.");
  const openPalladium = firewall.getByRole("link", { name: "Open Palladium" });
  assert.equal(await openPalladium.getAttribute("href"), externalUrl);
  await firewall.getByRole("link", { name: "Containers" }).click();
  await openPalladium.waitFor({ state: "visible" });
  assert.deepEqual(externalRequests, []);
  const popupOpened = firewall.waitForEvent("popup");
  await openPalladium.click();
  const popup = await popupOpened;
  await shows(popup, "Palladium sign-in fixture");
  assert.equal(await popup.evaluate(() => window.opener), null);
  assert.equal(externalRequests.length, 1);
  assert.equal(externalRequests[0].url, externalUrl);
  assert.equal(externalRequests[0].headers.referer, undefined);
  assert.equal(externalRequests[0].headers.authorization, undefined);
  await popup.close();
  firewallAvailability = "offline";
  await firewall.getByRole("link", { name: "Firewall", exact: true }).click();
  await shows(firewall, /Device offline. Firewall rules and network activity/);
  assert.equal(await openPalladium.count(), 0);
  firewallAnswers[deviceApi] = { data: { ...linked, online: false } };
  await firewall.clock.runFor(31_000);
  await shows(firewall, /Device offline. Firewall rules and network activity/);
  assert.equal(await openPalladium.count(), 0);
  console.log(
    "Palladium uses an authorized link with no prefetch, opener, referrer, or API token."
  );

  // The inventory has names only. Choose between exact live bindings even when the names match.
  firewallAvailability = undefined;
  firewallAnswers[deviceApi] = {
    data: {
      ...linux,
      firewallPreview: true,
      palladium: { ...linux.palladium, policyDestinations: true },
    },
  };
  const siblingTarget = { kind: "container", id: "container-2" };
  const newRuleTarget = { kind: "container", id: "container-3" };
  const dockerBinding = {
    ...policy.workloads[0],
    instance: "docker-system",
    ownerUid: 0,
    incarnation: "current-docker",
    coverage: "unsupported",
    reason: "firstPacketUnverified",
  };
  const podmanBinding = {
    ...dockerBinding,
    target: siblingTarget,
    runtime: "podman",
    instance: "podman-user",
    ownerUid: 1001,
    incarnation: "current-podman",
    coverage: "unsupported",
    reason: "firstPacketUnverified",
  };
  const containerPolicy = {
    ...policy,
    revisions: { ...policy.revisions, inventoryRevision: "inventory-1" },
    rules: [
      ...policy.rules.map((rule) => ({ ...rule, effectiveMode: null, coverage: "unsupported" })),
      {
        target: siblingTarget,
        savedMode: "limit",
        effectiveMode: null,
        coverage: "unsupported",
        pending: false,
      },
    ],
    workloads: [
      dockerBinding,
      {
        ...dockerBinding,
        target: newRuleTarget,
        incarnation: "current-docker-3",
        coverage: "unsupported",
        reason: "firstPacketUnverified",
      },
      {
        ...dockerBinding,
        target: { kind: "container", id: "unbound-docker" },
        incarnation: "unbound-incarnation",
        reason: "unbound",
      },
      podmanBinding,
    ],
  };
  policies.set(device.id, containerPolicy);
  await firewall.setViewportSize({ width: 1440, height: 900 });
  await firewall.goto(`${devicePage}/containers`);
  await firewall.getByRole("button", { name: "View Container Firewall" }).click();
  const targetSelect = firewall.getByRole("combobox", { name: "Container", exact: true });
  const chooseRuntime = async (container) => {
    const option = targetSelect.getByRole("option", { name: container });
    await option.waitFor({ state: "attached" });
    await targetSelect.selectOption({ label: await option.textContent() });
  };
  const scopedPreviews = [];
  await firewall.route("**/firewall/policy/preview", (route) => {
    scopedPreviews.push(route.request().postDataJSON());
    return route.fulfill({
      json: { data: { state: "available", preview: { can_activate: true } } },
    });
  });
  const scopedPreview = firewall.getByRole("dialog", { name: "Preview Rule" });
  await chooseRuntime(/Backup Worker.*Docker.*container-3/i);
  assert.equal(await targetSelect.getByRole("option", { name: /unbound-docker/ }).count(), 0);
  await shows(firewall, /^No rule$/);
  await firewall.getByRole("button", { name: "Preview Rule for Backup Worker" }).click();
  assert.equal(await scopedPreview.getByLabel("Mode").inputValue(), "allow");
  await scopedPreview.getByRole("button", { name: "Preview", exact: true }).click();
  await shows(firewall, "This rule can activate.");
  assert.deepEqual(scopedPreviews.shift(), {
    target: newRuleTarget,
    expected_revision: containerPolicy.revisions.rulesRevision,
    expected_incarnation: "current-docker-3",
    rule: { mode: "allow", sites: [] },
  });
  await firewall.keyboard.press("Escape");
  await scopedPreview.waitFor({ state: "hidden" });
  await shows(firewall, /^No rule$/);

  await chooseRuntime(/Backup Worker.*Docker.*container-1/i);
  await shows(firewall, "Saved mode");
  await shows(firewall, /^Block$/);
  await shows(firewall, /^No rule$/);
  await shows(firewall, "Destination details are redacted in this policy view.");
  await chooseRuntime(/Backup Worker.*Podman/i);
  await shows(firewall, /^Limit$/);
  await shows(firewall, /^No rule$/);
  assert.equal(await firewall.getByText("Allow", { exact: true }).count(), 0);

  await firewall.getByRole("button", { name: "Preview Rule for Backup Worker" }).click();
  await scopedPreview.getByLabel("Sites").fill("example.com");
  await scopedPreview.getByRole("button", { name: "Preview", exact: true }).click();
  await shows(firewall, "This rule can activate.");
  assert.deepEqual(scopedPreviews, [
    {
      target: siblingTarget,
      expected_revision: containerPolicy.revisions.rulesRevision,
      expected_incarnation: podmanBinding.incarnation,
      rule: { mode: "limit", sites: ["example.com"] },
    },
  ]);
  await firewall.keyboard.press("Escape");
  await scopedPreview.waitFor({ state: "hidden" });

  await firewall.getByRole("button", { name: "View Container Traffic" }).click();
  const olderScoped = firewall.getByRole("button", { name: "Load Older Activity" });
  await olderScoped.waitFor();
  assert.equal(await firewall.getByText("No matching activity.", { exact: true }).count(), 0);
  await olderScoped.click();
  await shows(firewall, /3 events/);
  assert.equal(await firewall.getByText("foreign-container", { exact: true }).count(), 0);
  await firewall.clock.runFor(2_500);
  await shows(firewall, /9 events/);
  assert.equal(await firewall.getByText(/8 events/).count(), 0);
  await firewall.getByText(/3 events/).waitFor({ state: "detached" });
  const closingScope = firewall.waitForResponse(
    (response) =>
      new URL(response.url()).pathname.endsWith("/firewall/activity") &&
      response.request().postDataJSON()?.query?.op === "close"
  );
  await firewall.getByRole("button", { name: "Hide Container Traffic" }).click();
  await firewall.getByText(/9 events/).waitFor({ state: "detached" });
  await closingScope;
  assert.deepEqual(scopedCalls, ["start", "older_page", "incremental", "incremental", "close"]);
  resetScope = true;
  await firewall.getByRole("button", { name: "View Container Traffic" }).click();
  await shows(
    firewall,
    "Refresh Container Firewall to verify the container before reopening traffic."
  );
  assert.equal(await firewall.getByRole("button", { name: "Refresh Activity" }).isDisabled(), true);
  await firewall.getByRole("button", { name: "Hide Container Traffic" }).click();

  await firewall.getByRole("button", { name: "Show Destination Details" }).click();
  await shows(firewall, "container-2.private.example");
  assert.equal(await firewall.getByText("container-1.private.example").count(), 0);
  assert.deepEqual(calls.slice(-2), [
    "status?refresh=true",
    "policy?refresh=true&withDestinations=true&containerBindings=true",
  ]);
  await firewall.getByRole("button", { name: "Hide Destination Details" }).click();
  await firewall.getByText("container-2.private.example").waitFor({ state: "detached" });
  await shows(firewall, "Destination details are redacted in this policy view.");

  policies.set(device.id, {
    ...containerPolicy,
    revisions: { ...containerPolicy.revisions, inventoryRevision: "inventory-2" },
    workloads: [dockerBinding, { ...podmanBinding, incarnation: "replacement-podman" }],
  });
  await firewall.setViewportSize({ width: 390, height: 844 });
  await firewall.getByRole("button", { name: "Refresh", exact: true }).click();
  await shows(
    firewall,
    "The selected container incarnation changed or is no longer verified. Select a container again."
  );
  assert.equal(await firewall.getByText("Limit", { exact: true }).count(), 0);
  assert.deepEqual(calls.slice(-2), [
    "status?refresh=true",
    "policy?refresh=true&containerBindings=true",
  ]);
  assert.equal(await firewall.evaluate(() => document.documentElement.scrollWidth), 390);
  await chooseRuntime(/Backup Worker.*Podman/i);
  await shows(firewall, /^Limit$/);

  policies.set(device.id, {
    ...containerPolicy,
    revisions: { ...containerPolicy.revisions, inventoryRevision: "inventory-unbound" },
    workloads: [
      dockerBinding,
      { ...podmanBinding, incarnation: "replacement-podman", reason: "unbound" },
    ],
  });
  await firewall.getByRole("button", { name: "Refresh", exact: true }).click();
  await shows(firewall, "The selected container is no longer verified. Select a container again.");
  assert.equal(await firewall.getByRole("button", { name: /^Preview Rule for/ }).count(), 0);
  assert.equal(await firewall.getByRole("button", { name: "View Container Traffic" }).count(), 0);

  const otherDevice = {
    ...linux,
    id: "01900000-0000-7000-8000-000000000003",
    name: "other-workstation",
  };
  const otherApi = `/api/v1/devices/${otherDevice.id}`;
  firewallAnswers[otherApi] = { data: otherDevice };
  policies.set(otherDevice.id, {
    ...containerPolicy,
    workloads: [podmanBinding],
    rules: [{ ...containerPolicy.rules[1], savedMode: "allow", effectiveMode: "block" }],
  });
  await firewall.goto(`${portal}/devices/${otherDevice.id}/containers`);
  await firewall.getByRole("button", { name: "View Container Firewall" }).click();
  await targetSelect.waitFor();
  assert.equal(await firewall.getByRole("button", { name: "Show Destination Details" }).count(), 0);
  assert.equal(await firewall.getByText("Limit", { exact: true }).count(), 0);
  await chooseRuntime(/Backup Worker.*Podman/i);
  await shows(firewall, /^Allow$/);
  await shows(firewall, /^Block$/);
  await firewall.clock.runFor(30_100);
  await shows(firewall, /Container firewall policy is stale/);
  assert.equal(await firewall.getByText("Saved mode", { exact: true }).count(), 0);
  await firewall.getByRole("button", { name: "Refresh", exact: true }).click();
  await shows(firewall, /^Saved mode$/);
  await shows(firewall, /^Block$/);
  firewallAnswers[otherApi] = { data: { ...otherDevice, online: false } };
  await firewall.clock.runFor(31_000);
  await shows(firewall, /Device offline. Firewall rules and network activity/);
  await targetSelect.waitFor({ state: "detached" });
  assert.equal(await firewall.getByText("Saved mode", { exact: true }).count(), 0);
  console.log(
    "Container Firewall passed exact binding, recreation, device isolation and offline purge."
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

  const reportTimedOut = shared.waitForEvent("requestfailed", {
    predicate: (request) => new URL(request.url()).pathname.includes(`/${slow.id}/telemetry`),
  });
  const healthyRefresh = shared.waitForResponse((response) =>
    new URL(response.url()).pathname.includes(`/${device.id}/telemetry`)
  );
  await shared.clock.runFor(31_000);
  await reportTimedOut;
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
  const logSearch = logs.getByRole("searchbox", { name: "Search Logs" });
  const slowRequest = (request) => parameters(request).get("search") === "slow";
  const slowStarted = logs.waitForRequest(slowRequest);
  await logSearch.fill("slow");
  await slowStarted;
  await shows(logs, "Log read 2");
  const filterAborted = logs.waitForEvent("requestfailed", { predicate: slowRequest });
  await logSearch.fill("newer filter");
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
