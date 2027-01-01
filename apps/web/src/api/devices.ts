import {
  type CreateEnrollmentTokenRequest,
  commandSchema,
  createdEnrollmentTokenSchema,
  type DeviceDto,
  detailsResponseSchema,
  deviceSchema,
  enrollmentTokenSchema,
  type HistoryRange,
  hubKeySchema,
  jobSchema,
  listResponseSchema,
  releaseSchema,
  sharingSchema,
  telemetryHistorySchema,
  telemetrySchema,
  type UpdateDeviceRequest,
  type UpdateSharingRequest,
} from "@headquarter/contracts";
import { apiFetch, send, withQuery } from "@web/api/client";
import { z } from "zod";

const PAGE = 100;

const device = detailsResponseSchema(deviceSchema);
const devices = listResponseSchema(deviceSchema);
const telemetry = detailsResponseSchema(telemetrySchema);
const history = detailsResponseSchema(telemetryHistorySchema);
const sharing = detailsResponseSchema(sharingSchema);
const command = detailsResponseSchema(commandSchema);
const commands = listResponseSchema(commandSchema);
const token = detailsResponseSchema(createdEnrollmentTokenSchema);
const tokens = listResponseSchema(enrollmentTokenSchema);
const hubKey = detailsResponseSchema(hubKeySchema);
const releases = listResponseSchema(releaseSchema);
const jobs = detailsResponseSchema(z.array(jobSchema));

const at = (id: string) => `/api/v1/devices/${id}`;

/** Every device the person may see: the ones in use, or the archived ones. */
export async function fetchDevices(archived: boolean, signal?: AbortSignal): Promise<DeviceDto[]> {
  const items: DeviceDto[] = [];
  while (true) {
    const query = { archived, limit: PAGE, offset: items.length };
    const page = await apiFetch(withQuery("/api/v1/devices", query), devices, { signal });
    items.push(...page.items);
    if (page.items.length === 0 || items.length >= page.total) return items;
  }
}

export async function fetchDevice(id: string, signal?: AbortSignal) {
  return (await apiFetch(at(id), device, { signal })).data;
}

export async function updateDevice(id: string, json: UpdateDeviceRequest) {
  return (await apiFetch(at(id), device, { method: "PATCH", json })).data;
}

export type DeviceAction = "approve" | "reject" | "revoke" | "rotate-key";

export async function actOnDevice(id: string, action: DeviceAction): Promise<void> {
  await send(`${at(id)}/${action}`, { method: "POST" });
}

export async function deleteDevice(id: string): Promise<void> {
  await send(at(id), { method: "DELETE" });
}

export async function fetchTelemetry(id: string, signal?: AbortSignal) {
  return (await apiFetch(`${at(id)}/telemetry`, telemetry, { signal })).data;
}

export async function fetchHistory(
  id: string,
  field: string,
  range: HistoryRange,
  signal?: AbortSignal
) {
  const path = withQuery(`${at(id)}/telemetry/${field}`, { range });
  return (await apiFetch(path, history, { signal })).data;
}

export async function fetchSharing(id: string, signal?: AbortSignal) {
  return (await apiFetch(`${at(id)}/sharing`, sharing, { signal })).data;
}

export async function updateSharing(id: string, json: UpdateSharingRequest) {
  return (await apiFetch(`${at(id)}/sharing`, sharing, { method: "PATCH", json })).data;
}

export async function addLogPath(id: string, pattern: string): Promise<void> {
  await send(`${at(id)}/log-paths`, { method: "POST", json: { pattern } });
}

export async function removeLogPath(id: string, pattern: string): Promise<void> {
  await send(withQuery(`${at(id)}/log-paths`, { pattern }), { method: "DELETE" });
}

/** The newest changes sent to a device. */
export async function fetchCommands(id: string, signal?: AbortSignal) {
  return (await apiFetch(withQuery(`${at(id)}/commands`, { limit: PAGE }), commands, { signal }))
    .items;
}

export type NewChange = { deviceIds: string[]; capability: string; arguments: unknown };

export async function sendChange(json: NewChange) {
  return (await apiFetch("/api/v1/commands", commands, { method: "POST", json })).items;
}

export async function answerChange(id: string, answer: "approve" | "decline" | "cancel") {
  const path = `/api/v1/commands/${id}/${answer}`;
  return (await apiFetch(path, command, { method: "POST" })).data;
}

export async function createToken(json: CreateEnrollmentTokenRequest) {
  return (await apiFetch("/api/v1/enrollment-tokens", token, { method: "POST", json })).data;
}

export async function fetchTokens(signal?: AbortSignal) {
  return (await apiFetch("/api/v1/enrollment-tokens", tokens, { signal })).items;
}

export async function cancelToken(id: string): Promise<void> {
  await send(`/api/v1/enrollment-tokens/${id}`, { method: "DELETE" });
}

export async function fetchReleases(signal?: AbortSignal) {
  return (await apiFetch("/api/v1/releases", releases, { signal })).items;
}

export async function fetchJobs(signal?: AbortSignal) {
  return (await apiFetch("/api/v1/jobs", jobs, { signal })).data;
}

export async function fetchHubKey(signal?: AbortSignal) {
  return (await apiFetch("/api/v1/hub-key", hubKey, { signal })).data;
}

export async function rotateHubKey(step: "start" | "cancel" | "complete"): Promise<void> {
  const path = `/api/v1/hub-key/rotation${step === "complete" ? "/complete" : ""}`;
  await send(path, { method: step === "cancel" ? "DELETE" : "POST" });
}
