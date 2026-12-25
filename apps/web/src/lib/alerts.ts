// Alerts in words.

import type { AlertDto, AlertSeverity } from "@headquarter/contracts";
import { duration, when } from "@web/lib/time";

export const SEVERITIES: Record<AlertSeverity, string> = {
  critical: "Critical",
  warning: "Warning",
};

const CHANNELS: Record<string, string> = { push: "Push", email: "Email" };

export const channelName = (channel: string) => CHANNELS[channel] ?? channel;

/** `disk-full` as `Disk Full`. */
export const ruleName = (key: string) =>
  key
    .split("-")
    .map((word) => (word === "cpu" ? "CPU" : word.charAt(0).toUpperCase() + word.slice(1)))
    .join(" ");

/** How long a silence may last, as minutes and their name. */
export const SILENCE_MINUTES: [string, string][] = [
  ["60", "1 Hour"],
  ["480", "8 Hours"],
  ["1440", "1 Day"],
  ["10080", "1 Week"],
  ["43200", "30 Days"],
];

/** Since when, who has seen it, and how it ended. */
export function progress(alert: AlertDto): string {
  const seen =
    alert.acknowledgedAt &&
    `Acknowledged${alert.acknowledgedBy ? ` By ${alert.acknowledgedBy}` : ""}`;
  if (!alert.resolvedAt) return [`Since ${when(alert.firedAt)}`, seen].filter(Boolean).join(" · ");
  const seconds = (Date.parse(alert.resolvedAt) - Date.parse(alert.firedAt)) / 1000;
  // Nobody saw it get well, so it must not read as if it did.
  const end = alert.resolution === "recovered" ? "Recovered" : "No Longer Watched";
  return [`${end} ${when(alert.resolvedAt)}`, `After ${duration(seconds)}`, seen]
    .filter(Boolean)
    .join(" · ");
}
