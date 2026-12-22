import {
  appConfigurationSchema,
  appLogsResponseSchema,
  appSchema,
  detailsResponseSchema,
  detectedContainerSchema,
  listResponseSchema,
} from "@headquarter/contracts";
import { apiFetch, send, withQuery } from "@web/api/client";

const app = detailsResponseSchema(appSchema);
const apps = listResponseSchema(appSchema);
const configuration = detailsResponseSchema(appConfigurationSchema);
const containers = listResponseSchema(detectedContainerSchema);
const logs = detailsResponseSchema(appLogsResponseSchema);

const at = (key: string) => `/api/v1/apps/${encodeURIComponent(key)}`;

export async function fetchApps() {
  return (await apiFetch("/api/v1/apps", apps)).items;
}

export async function fetchApp(key: string) {
  return (await apiFetch(at(key), app)).data;
}

export async function pinApp(key: string, pinned: boolean): Promise<void> {
  await send(`${at(key)}/pin`, { method: pinned ? "PUT" : "DELETE" });
}

/** An icon file from the hub, which only answers people who may see the app. */
export async function fetchIcon(path: string): Promise<Blob> {
  return (await send(path)).blob();
}

export async function fetchAppConfiguration() {
  return (await apiFetch("/api/v1/app-configuration", configuration)).data;
}

export async function fetchDetectedContainers() {
  return (await apiFetch("/api/v1/app-configuration/containers", containers)).items;
}

export async function fetchAppLogs(key: string) {
  return (await apiFetch(withQuery(`${at(key)}/logs`, { limit: 50 }), logs)).data;
}
