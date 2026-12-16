import { type App, logSchema, publicApp, snapshot, workspace } from "@web/model";

async function request(path: string, method = "GET", app?: App): Promise<unknown> {
  const response = await fetch(`/__demo/${path}`, {
    method,
    cache: "no-store",
    headers: { "Content-Type": "application/json" },
    body: app ? JSON.stringify(app) : undefined,
  });
  if (!response.ok)
    throw new Error(response.status === 403 ? "Not allowed" : "Could not save sample data.");
  return response.json();
}
export async function loadSample() {
  return snapshot.parse(
    await request(/^\/public\/*$/.test(location.pathname) ? "public" : "portal")
  );
}
export async function editApp(method: "PUT" | "DELETE", app: App) {
  const changes = workspace.pick({ apps: true, activity: true });
  return changes.parse(await request("apps", method, app));
}
export async function switchView(view: "start" | "end") {
  await request(view, "POST");
  location.replace("/");
}

export async function previewAudience(audience: "user" | "manager") {
  return publicApp.array().parse(await request(`audience/${audience}`));
}
export async function pollLogs(signal: AbortSignal) {
  const response = await fetch("/__demo/logs", { signal, cache: "no-store" });
  if (!response.ok) throw new Error("Sample log stream unavailable");
  return logSchema.parse(await response.json());
}
