import type { LogLevel, LogLineDto, LogsStatus } from "@headquarter/contracts";
import path from "@web/routes/path";

export const LEVELS: Record<LogLevel, string> = {
  debug: "Debug",
  info: "Info",
  warning: "Warning",
  error: "Error",
};

/** A level as the lowest one to show or to collect. */
export const MINIMUMS: Record<LogLevel, string> = {
  debug: "All Levels",
  info: "Info And Above",
  warning: "Warnings And Errors",
  error: "Errors Only",
};

/** Why there are no lines. */
export const LOGS_EMPTY: Record<LogsStatus, string> = {
  off: "This Hub Does Not Store Logs",
  notShared: "No Log Source Is Shared",
  sourceOff: "The Log Source Is Off",
  notLinked: "No Container Is Linked To The App",
  collecting: "No Lines In This Time",
};

/** The lines with a key each. Lines have no id, and one can repeat in the same moment. */
export function keyed(lines: LogLineDto[]): { key: string; line: LogLineDto }[] {
  const seen = new Map<string, number>();
  return lines.map((line) => {
    const same = `${line.time} ${line.deviceId} ${line.name} ${line.message}`;
    const number = seen.get(same) ?? 0;
    seen.set(same, number + 1);
    return { key: `${same} ${number}`, line };
  });
}

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

export const LOG_TIMES: [value: string, name: string, milliseconds: number][] = [
  ["15m", "Last 15 Minutes", 15 * MINUTE],
  ["1h", "Last 1 Hour", HOUR],
  ["6h", "Last 6 Hours", 6 * HOUR],
  ["24h", "Last 24 Hours", 24 * HOUR],
  ["7d", "Last 7 Days", 7 * 24 * HOUR],
];

export const DEFAULT_TIME = "1h";

export const timeName = (value: string) =>
  LOG_TIMES.find(([key]) => key === value)?.[1] ?? "Chosen Time";

/** The Logs screen for a span of time. */
export function logsBetween(from: number, to: number, device?: string): string {
  const query = new URLSearchParams({
    from: new Date(from).toISOString(),
    to: new Date(to).toISOString(),
  });
  if (device) query.set("source", `device:${device}`);
  return `${path.logs}?${query}`;
}

/** The Logs screen with what the device wrote in the minute before and after a line. */
export function linesAround({ time, deviceId }: LogLineDto): string {
  const at = Date.parse(time);
  return logsBetween(at - MINUTE, at + MINUTE, deviceId);
}
