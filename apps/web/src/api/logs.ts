import {
  detailsResponseSchema,
  deviceLogStorageSchema,
  hubLogsSchema,
  type LogLevel,
  logStorageSchema,
} from "@headquarter/contracts";
import { apiFetch, withQuery } from "@web/api/client";

const logs = detailsResponseSchema(hubLogsSchema);
const storage = detailsResponseSchema(logStorageSchema);
const deviceStorage = detailsResponseSchema(deviceLogStorageSchema);

/** The most lines one read answers. */
export const LOG_LIMIT = 1000;

export type LogsQuery = {
  from?: string;
  to?: string;
  minimum?: LogLevel;
  device?: string;
  app?: string;
  search?: string;
  limit?: number;
};

export async function fetchLogs(query: LogsQuery, signal?: AbortSignal) {
  return (await apiFetch(withQuery("/api/v1/logs", query), logs, { signal })).data;
}

export async function fetchLogStorage(signal?: AbortSignal) {
  return (await apiFetch("/api/v1/settings/logs", storage, { signal })).data;
}

export async function fetchDeviceLogStorage(id: string, signal?: AbortSignal) {
  return (await apiFetch(`/api/v1/devices/${id}/log-storage`, deviceStorage, { signal })).data;
}
