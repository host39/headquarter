import type { IncomingMessage, ServerResponse } from "node:http";
import { sample } from "#demo/data";
import { appSchema, levels, publicApp, type Workspace } from "#model";

// Rsbuild preview scenarios only. The selection is not a login or an authorization mechanism.
// Production pages require the hub and its rsauth guard (#24).
function send(response: ServerResponse, status: number, value: unknown) {
  response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  response.end(JSON.stringify(value));
}
async function edit(request: IncomingMessage, data: Workspace) {
  let input = "";
  request.setEncoding("utf8");
  for await (const chunk of request) {
    input += chunk;
    if (input.length > 150000) throw new Error("App too large");
  }
  const app = appSchema.parse(JSON.parse(input));
  const previous = data.apps.find((item) => item.id === app.id);
  if (request.method === "DELETE") {
    data.apps = data.apps.filter((item) => item.id !== app.id);
    return;
  }
  if (previous && previous.access !== app.access) {
    data.activity.unshift({
      person: data.person,
      time: "Now",
      device: "Headquarter",
      action: `Changed ${app.name} access from ${previous.access} to ${app.access}`,
      outcome: "Done",
      reason: "",
    });
  }
  app.status =
    previous && app.address === previous.address && app.health && app.health === previous.health
      ? previous.status
      : null;
  if (previous) data.apps = data.apps.map((item) => (item.id === app.id ? app : item));
  else if (data.apps.length < 64) data.apps.push(app);
  else throw new Error("Sample limit exceeded");
}
function choose(response: ServerResponse, view: "admin" | "public") {
  response.setHeader("Set-Cookie", `hq-sample=${view}; Path=/; HttpOnly; SameSite=Lax`);
}

function deny(response: ServerResponse) {
  send(response, 403, { error: "Not allowed" });
}

async function change(
  path: string,
  request: IncomingMessage,
  response: ServerResponse,
  admin: boolean,
  data: Workspace
) {
  if (
    request.headers["content-type"] !== "application/json" ||
    request.headers["sec-fetch-site"] === "cross-site"
  )
    return deny(response);
  if (request.method === "POST" && (path === "/__demo/start" || path === "/__demo/end")) {
    choose(response, path === "/__demo/start" ? "admin" : "public");
    return send(response, 200, {});
  }
  if (!admin) return deny(response);
  if (path !== "/__demo/apps" || !["PUT", "DELETE"].includes(request.method ?? ""))
    return send(response, 404, { error: "Unknown sample action" });
  try {
    await edit(request, data);
    send(response, 200, { apps: data.apps, activity: data.activity });
  } catch {
    send(response, 400, { error: "Check the app details and icon size." });
  }
}

export function serveDemo() {
  const data = sample();
  let cursor = 0;
  function read(path: string, response: ServerResponse, admin: boolean) {
    if (path === "/__demo/logs") {
      if (!admin) return deny(response);
      const line = data.logs[cursor++ % 9];
      return send(response, 200, { ...line, time: Date.now() });
    }
    if (path === "/__demo/portal" && admin) {
      // Anchor the relative sample times to each visit, even after the preview server has been idle.
      const elapsed = Date.now() - data.logs[0].time;
      return send(response, 200, {
        ...data,
        logs: data.logs.map((line) => ({ ...line, time: line.time + elapsed })),
      });
    }
    return audience(path, response, admin);
  }
  function audience(path: string, response: ServerResponse, admin: boolean) {
    if (path === "/__demo/public" || path === "/__demo/portal") {
      return send(response, 200, { view: "public", apps: project(0) });
    }
    if (path === "/__demo/audience/user" || path === "/__demo/audience/manager") {
      if (!admin) return deny(response);
      return send(response, 200, project(path.endsWith("/user") ? 1 : 2));
    }
    return send(response, 404, { error: "Unknown sample view" });
  }
  function project(maxLevel: number) {
    return data.apps
      .filter((app) => levels.indexOf(app.access) <= maxLevel)
      .map((app) => publicApp.parse(app));
  }
  return (request: IncomingMessage, response: ServerResponse, next: () => void) => {
    const path = request.url?.split("?")[0].replace(/\/+$/, "") ?? "";
    const mode = request.headers.cookie?.match(/(?:^|; *)hq-sample=(admin|public)(?:;|$)/)?.[1];
    if (path.startsWith("/__demo/")) {
      return request.method === "GET"
        ? read(path, response, mode === "admin")
        : change(path, request, response, mode === "admin", data);
    }
    if (path === "/apps/manage" && mode !== "admin") return deny(response);
    if (!mode && request.method === "GET" && request.headers.accept?.includes("text/html")) {
      choose(response, path === "/public" ? "public" : "admin");
    }
    next();
  };
}
