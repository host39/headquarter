import assert from "node:assert/strict";
import { createServer } from "node:http";
import { test } from "node:test";
import { serveDemo } from "#demo/server";

test("signed-out requests have public fields and records only, including after an access edit", async (context) => {
  const handler = serveDemo();
  const server = createServer((request, response) =>
    handler(request, response, () => response.end())
  );
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  context.after(() => server.close());
  const address = server.address();
  assert(address && typeof address !== "string");
  const base = `http://127.0.0.1:${address.port}`;
  const visitor = { cookie: "hq-sample=public", "content-type": "application/json" };
  const admin = { cookie: "hq-sample=admin", "content-type": "application/json" };
  for (const headers of [{}, visitor]) {
    const response = await fetch(`${base}/__demo/portal`, { headers });
    const data = await response.json();
    assert.equal(data.view, "public");
    assert.equal(data.apps.length, 4);
    assert.doesNotMatch(JSON.stringify(data), /milestones|John Doe|health|logs|pinned|access/);
    assert.equal((await fetch(`${base}/apps/manage`, { headers })).status, 403);
  }
  assert.equal((await fetch(`${base}/__demo/logs`, { headers: visitor })).status, 403);
  assert.equal((await fetch(`${base}/__demo/logs`, { headers: admin })).status, 200);
  const data = await (await fetch(`${base}/__demo/portal`, { headers: admin })).json();
  assert.equal(data.apps.length, 16);
  for (const [audience, count] of [
    ["user", 11],
    ["manager", 14],
  ] as const) {
    const url = `${base}/__demo/audience/${audience}`;
    assert.equal((await fetch(url, { headers: visitor })).status, 403);
    const projection = await (await fetch(url, { headers: admin })).json();
    assert.equal(projection.length, count);
    assert.doesNotMatch(
      JSON.stringify(projection),
      /grafana|adguard-home|health|logs|pinned|access/
    );
  }
  const app = data.apps[0];
  app.access = "Public";
  const body = JSON.stringify(app);
  assert.equal(
    (await fetch(`${base}/__demo/apps`, { headers: visitor, method: "PUT", body })).status,
    403
  );
  const updated = await (
    await fetch(`${base}/__demo/apps`, { headers: admin, method: "PUT", body })
  ).json();
  assert.match(updated.activity[0].action, /Signed-In Users to Public/);
  const preview = await (await fetch(`${base}/__demo/public`, { headers: admin })).json();
  assert.equal(preview.apps.length, 5);
  assert.equal(preview.apps[0].name, app.name);
  assert.equal(
    (
      await fetch(`${base}/__demo/apps`, {
        headers: admin,
        method: "PUT",
        body: JSON.stringify({ ...app, address: "javascript:void(0)" }),
      })
    ).status,
    400
  );
});
