import type { HistoryPointDto, HistoryRange } from "@headquarter/contracts";
import { DAY, toClock, toMonthDay } from "@web/lib/time";

export const RANGES: Record<HistoryRange, { name: string; short: string; milliseconds: number }> = {
  "24h": { name: "Last 24 Hours", short: "24H", milliseconds: DAY },
  "7d": { name: "Last 7 Days", short: "7D", milliseconds: 7 * DAY },
  "30d": { name: "Last 30 Days", short: "30D", milliseconds: 30 * DAY },
  "90d": { name: "Last 90 Days", short: "90D", milliseconds: 90 * DAY },
};

const HISTORY_RANGES = Object.keys(RANGES) as HistoryRange[];

export const rangeNames = Object.fromEntries(
  HISTORY_RANGES.map((range) => [range, RANGES[range].name])
) as Record<HistoryRange, string>;

export const rangeShorts = Object.fromEntries(
  HISTORY_RANGES.map((range) => [range, RANGES[range].short])
) as Record<HistoryRange, string>;

/** A spot in a chart, both from 0 (left, bottom) to 1. */
export type Spot = { x: number; y: number; point: HistoryPointDto };

/** A gap this many times the usual distance between points is a time without reports. */
const GAP = 4;

/** The lines of a chart: a new one starts after a time without reports. */
export function toLines(
  points: HistoryPointDto[],
  from: number,
  to: number,
  max: number
): Spot[][] {
  const times = points.map(({ time }) => Date.parse(time));
  const steps = times.slice(1).map((time, index) => time - (times[index] ?? time));
  const usual = steps.toSorted((a, b) => a - b)[Math.floor(steps.length / 2)] ?? 0;
  const lines: Spot[][] = [];
  points.forEach((point, index) => {
    const time = times[index] ?? 0;
    const spot = {
      x: Math.min(1, Math.max(0, (time - from) / (to - from))),
      y: Math.min(1, Math.max(0, point.average / max)),
      point,
    };
    const line = lines.at(-1);
    if (line && (steps[index - 1] ?? 0) <= usual * GAP) line.push(spot);
    else lines.push([spot]);
  });
  return lines;
}

/** The lines as an SVG path in a box of `width` by `height`. */
export function toPath(lines: Spot[][], width: number, height: number): string {
  return lines
    .map((line) =>
      line
        .map(({ x, y }, index) => {
          const spot = `${(x * width).toFixed(1)},${((1 - y) * height).toFixed(1)}`;
          return `${index === 0 ? "M" : "L"}${spot}`;
        })
        .join("")
    )
    .join("");
}

/** The space under the lines. */
export function toArea(lines: Spot[][], width: number, height: number): string {
  return lines
    .filter((line) => line.length > 1)
    .map((line) => {
      const start = ((line[0]?.x ?? 0) * width).toFixed(1);
      const end = ((line.at(-1)?.x ?? 0) * width).toFixed(1);
      return `${toPath([line], width, height)}L${end},${height}L${start},${height}Z`;
    })
    .join("");
}

/** The words under a chart: four times and `Now`. */
export function timeLabels(range: HistoryRange, now: number): string[] {
  const { milliseconds } = RANGES[range];
  const word = range === "24h" ? toClock : toMonthDay;
  return [1, 0.75, 0.5, 0.25].map((part) => word(now - milliseconds * part)).concat("Now");
}

/** A round number to end an axis at. */
export function ceiling(value: number): number {
  const steps = [1, 2, 5, 10, 20, 50, 100];
  return steps.find((step) => value <= step) ?? Math.ceil(value / 100) * 100;
}
