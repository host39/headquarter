// The hosted MCP sign-in as a browser does it (docs/mcp.md). The tests of apps/mcp call the routes
// directly and cannot see which `Origin` a browser sends. Run by scripts/test-mcp-browser.sh.
//
//   node scripts/mcp-browser.mjs <mcp url> <username>   (password in MCP_BROWSER_PASSWORD)

import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { chromium } from "playwright-core";

const [server, username] = process.argv.slice(2);
const password = process.env.MCP_BROWSER_PASSWORD;

const post = async (path, body, headers = {}) => {
  const answer = await fetch(`${server}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
  assert.ok(answer.ok, `${path} answered ${answer.status}`);
  return answer.json();
};

// The AI client's callback, which also serves a page of another site that posts the form.
let forged = "";
const other = createServer((_request, response) => {
  response.writeHead(200, { "Content-Type": "text/html" }).end(forged);
});
other.listen(0, "127.0.0.1");
await once(other, "listening");
const callback = `http://127.0.0.1:${other.address().port}/callback`;

const client = await post("/register", { client_name: "Browser test", redirect_uris: [callback] });
const verifier = randomBytes(32).toString("base64url");
const request = {
  response_type: "code",
  client_id: client.client_id,
  redirect_uri: callback,
  code_challenge: createHash("sha256").update(verifier).digest("base64url"),
  code_challenge_method: "S256",
  state: "browser-test",
};

const browser = await chromium.launch(
  process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: "chrome" }
);
try {
  const page = await browser.newPage();

  // Another site is refused, also when it hides where it is from (`Origin: null`).
  const fields = Object.entries({ ...request, username, password })
    .map(([name, value]) => `<input name="${name}" value="${value}">`)
    .join("");
  for (const policy of ["strict-origin-when-cross-origin", "no-referrer"]) {
    forged =
      `<meta name="referrer" content="${policy}">` +
      `<form method="post" action="${server}/authorize">${fields}<button>Go</button></form>`;
    await page.goto(callback);
    const [refused] = await Promise.all([
      page.waitForResponse((response) => response.request().method() === "POST"),
      page.click("button"),
    ]);
    assert.equal(refused.status(), 403, `a form of another site with ${policy}`);
  }

  forged = "Connected";
  // A wrong password shows the form again with what went wrong, and no code.
  await page.goto(`${server}/authorize?${new URLSearchParams(request)}`);
  await page.fill('input[name="username"]', username);
  await page.fill('input[name="password"]', `${password}-wrong`);
  const [wrong] = await Promise.all([
    page.waitForResponse((response) => response.request().method() === "POST"),
    page.click('button[type="submit"]'),
  ]);
  assert.equal(wrong.status(), 401, "a wrong password");
  await page.locator('input[name="password"]').waitFor();
  assert.ok(page.url().startsWith(server), "a wrong password stays on the server");

  await page.goto(`${server}/authorize?${new URLSearchParams(request)}`);
  await page.fill('input[name="username"]', username);
  await page.fill('input[name="password"]', password);
  await page.check('input[name="read_only"]');
  await page.click('button[type="submit"]');
  await page.waitForURL(`${callback}?**`, { timeout: 30_000 });
  const code = new URL(page.url()).searchParams.get("code");
  assert.ok(code, "the client got a code");

  const tokens = await post(
    "/token",
    new URLSearchParams({
      grant_type: "authorization_code",
      code,
      code_verifier: verifier,
      client_id: client.client_id,
      redirect_uri: callback,
    }).toString(),
    { "Content-Type": "application/x-www-form-urlencoded" }
  );
  const called = await post(
    "/mcp",
    { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_devices" } },
    { Accept: "application/json", Authorization: `Bearer ${tokens.access_token}` }
  );
  assert.equal(called.error, undefined, JSON.stringify(called.error));
  assert.notEqual(called.result.isError, true, JSON.stringify(called.result));
  const tools = await post(
    "/mcp",
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { Accept: "application/json", Authorization: `Bearer ${tokens.access_token}` }
  );
  const names = tools.result.tools.map((tool) => tool.name);
  assert.ok(names.includes("app_logs"), "read-only admin retains administrator reads");
  assert.ok(!names.includes("send_command") && !names.includes("decline_command"));
  process.stdout.write("Signed in read-only with a browser and checked the scoped tools.\n");
} finally {
  await browser.close();
  other.close();
}
