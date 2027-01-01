import {
  alertChannelTestSchema,
  alertRulesSchema,
  alertSchema,
  alertSilenceSchema,
  type CreateAlertSilenceRequest,
  detailsResponseSchema,
  listResponseSchema,
} from "@headquarter/contracts";
import { apiFetch, send, withQuery } from "@web/api/client";
import { z } from "zod";

const PAGE = 100;

const alerts = listResponseSchema(alertSchema);
const rules = detailsResponseSchema(alertRulesSchema);
const silence = detailsResponseSchema(alertSilenceSchema);
const silences = detailsResponseSchema(z.array(alertSilenceSchema));
const tests = detailsResponseSchema(z.array(alertChannelTestSchema));

export type AlertsQuery = { open: boolean; deviceId?: string };

export function fetchAlerts(query: AlertsQuery, offset = 0, signal?: AbortSignal) {
  return apiFetch(withQuery("/api/v1/alerts", { ...query, limit: PAGE, offset }), alerts, {
    signal,
  });
}

export async function acknowledgeAlert(id: string): Promise<void> {
  await send(`/api/v1/alerts/${id}/acknowledge`, { method: "POST" });
}

export async function fetchAlertRules(signal?: AbortSignal) {
  return (await apiFetch("/api/v1/alert-rules", rules, { signal })).data;
}

export async function fetchSilences(signal?: AbortSignal) {
  return (await apiFetch("/api/v1/alert-silences", silences, { signal })).data;
}

export async function createSilence(json: CreateAlertSilenceRequest) {
  return (await apiFetch("/api/v1/alert-silences", silence, { method: "POST", json })).data;
}

export async function endSilence(id: string): Promise<void> {
  await send(`/api/v1/alert-silences/${id}`, { method: "DELETE" });
}

/** Sends a test message to every channel. */
export async function testChannels() {
  return (await apiFetch("/api/v1/alert-channels/test", tests, { method: "POST" })).data;
}
