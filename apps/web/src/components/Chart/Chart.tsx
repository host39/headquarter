import type { HistoryPointDto, HistoryRange } from "@headquarter/contracts";
import { RANGES, type Spot, timeLabels, toArea, toLines, toPath } from "@web/lib/chart";
import { when } from "@web/lib/time";
import { type FC, type PointerEvent, useState } from "react";

const WIDTH = 600;
const HEIGHT = 160;

type ChartProps = {
  name: string;
  /** Next to the name, such as the value now. */
  note?: string;
  points: HistoryPointDto[];
  range: HistoryRange;
  /** The value at the top. */
  max: number;
  format: (value: number) => string;
  /** The second of two charts in one card. */
  second?: boolean;
};

/** One value over time, with its peak in words and each point under the pointer. */
export const Chart: FC<ChartProps> = ({ name, note, points, range, max, format, second }) => {
  const [near, setNear] = useState<Spot>();
  const now = Date.now();
  const lines = toLines(points, now - RANGES[range].milliseconds, now, max);
  const spots = lines.flat();
  const color = second ? "text-up" : "text-accent";
  const peak = points.reduce((highest, point) => Math.max(highest, point.maximum), 0);
  const summary = points.length > 0 ? `Peak ${format(peak)}` : undefined;

  const look = (event: PointerEvent<HTMLDivElement>) => {
    const { left, width } = event.currentTarget.getBoundingClientRect();
    const x = (event.clientX - left) / width;
    setNear(
      spots.reduce<Spot | undefined>(
        (best, spot) => (!best || Math.abs(spot.x - x) < Math.abs(best.x - x) ? spot : best),
        undefined
      )
    );
  };

  return (
    <figure className="min-w-0">
      <figcaption className="mb-2 flex items-baseline justify-between gap-3">
        <span className="truncate font-medium">{name}</span>
        <span className="text-[13px] whitespace-nowrap text-muted tabular-nums">
          {near
            ? `${when(near.point.time)} · ${format(near.point.average)}`
            : [note, summary].filter(Boolean).join(" · ")}
        </span>
      </figcaption>
      <div className="grid grid-cols-[2.5rem_minmax(0,1fr)] text-[11px] text-muted">
        <div aria-hidden className="flex h-28 flex-col justify-between">
          {[1, 0.5, 0].map((part) => (
            <span key={part} className="-my-2 leading-4">
              {format(max * part)}
            </span>
          ))}
        </div>
        <div
          className="relative h-28"
          onPointerMove={look}
          onPointerLeave={() => setNear(undefined)}
        >
          <svg
            viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
            preserveAspectRatio="none"
            className={`h-full w-full overflow-visible ${color}`}
            aria-hidden="true"
          >
            <path
              d={`M0,0H${WIDTH}M0,${HEIGHT / 2}H${WIDTH}M0,${HEIGHT}H${WIDTH}`}
              className="stroke-divider"
              vectorEffect="non-scaling-stroke"
            />
            <path d={toArea(lines, WIDTH, HEIGHT)} fill="currentColor" fillOpacity="0.14" />
            <path
              d={toPath(lines, WIDTH, HEIGHT)}
              fill="none"
              stroke="currentColor"
              strokeWidth="1.75"
              strokeLinecap="round"
              strokeLinejoin="round"
              vectorEffect="non-scaling-stroke"
            />
          </svg>
          {near && (
            <span
              aria-hidden
              className={`absolute size-2 -translate-x-1/2 -translate-y-1/2 rounded-full bg-current ring-2 ring-surface ${color}`}
              style={{ left: `${near.x * 100}%`, top: `${(1 - near.y) * 100}%` }}
            />
          )}
          {points.length === 0 && (
            <span className="absolute inset-0 flex items-center justify-center text-[13px]">
              No Reports In This Time
            </span>
          )}
        </div>
        <div aria-hidden className="col-start-2 mt-1.5 flex justify-between">
          {timeLabels(range, now).map((label) => (
            <span key={label}>{label}</span>
          ))}
        </div>
      </div>
    </figure>
  );
};
