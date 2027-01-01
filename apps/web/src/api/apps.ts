import {
  appConfigurationSchema,
  appLogsResponseSchema,
  appSchema,
  detailsResponseSchema,
  detectedContainerSchema,
  listResponseSchema,
} from "@headquarter/contracts";
import { apiFetch, send, withQuery } from "@web/api/client";

const apps = listResponseSchema(appSchema);
const configuration = detailsResponseSchema(appConfigurationSchema);
const containers = listResponseSchema(detectedContainerSchema);
const logs = detailsResponseSchema(appLogsResponseSchema);

const at = (key: string) => `/api/v1/apps/${encodeURIComponent(key)}`;

type AppsAccess = { session: string } | { anonymous: true };

export async function fetchApps(access: AppsAccess & { signal: AbortSignal }) {
  return (await apiFetch("/api/v1/apps", apps, { ...access, cache: "no-store" })).items;
}

export function fetchPublicApps(signal: AbortSignal) {
  return fetchApps({ anonymous: true, signal });
}

export async function pinApp(
  key: string,
  pinned: boolean,
  session: { session: string; signal: AbortSignal }
): Promise<void> {
  await send(`${at(key)}/pin`, { ...session, method: pinned ? "PUT" : "DELETE" });
}

/** An icon file from the hub, which only answers people who may see the app. */
export async function fetchIcon(
  path: string,
  access: AppsAccess & { signal: AbortSignal }
): Promise<Blob> {
  // The same URL can serve different audiences. Ask the hub to authorize each fetch.
  return (await send(path, { ...access, cache: "no-store" })).blob();
}

export async function fetchAppConfiguration(signal?: AbortSignal) {
  return (await apiFetch("/api/v1/app-configuration", configuration, { signal })).data;
}

export async function fetchDetectedContainers(signal?: AbortSignal) {
  return (await apiFetch("/api/v1/app-configuration/containers", containers, { signal })).items;
}

export async function fetchAppLogs(key: string, signal?: AbortSignal) {
  return (await apiFetch(withQuery(`${at(key)}/logs`, { limit: 50 }), logs, { signal })).data;
}
