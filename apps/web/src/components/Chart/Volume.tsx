import type { LogVolumeDto } from "@headquarter/contracts";
import { Card } from "@web/components/Card/Card";
import { count } from "@web/lib/text";
import { toClock, when } from "@web/lib/time";
import type { FC } from "react";

const LEVELS = [
  ["error", "Error", "bg-down"],
  ["warning", "Warning", "bg-degraded"],
  ["info", "Info", "bg-control"],
] as const;

type VolumeProps = {
  /** Oldest first; steps without lines are left out. */
  volume: LogVolumeDto[];
  /** Seconds one bar covers. */
  step: number;
  from: number;
  to: number;
  /** Shows the time of one bar. */
  onPick: (from: number, to: number) => void;
};

/** How many lines there were over time, stacked by level. */
export const Volume: FC<VolumeProps> = ({ volume, step, from, to, onPick }) => {
  const size = step * 1000;
  const first = Math.floor(from / size) * size;
  const byTime = new Map(volume.map((bar) => [Date.parse(bar.time), bar]));
  const bars = Array.from({ length: Math.ceil((to - first) / size) }, (_, index) => {
    const time = first + index * size;
    const { debug = 0, info = 0, warning = 0, error = 0 } = byTime.get(time) ?? {};
    return { time, info: info + debug, warning, error };
  });
  const most = Math.max(1, ...bars.map((bar) => bar.info + bar.warning + bar.error));
  const label = to - from > 24 * 3_600_000 ? when : toClock;
  return (
    <Card
      title="Volume"
      padded
      actions={LEVELS.toReversed().map(([level, name, color]) => (
        <span key={level} className="ml-2 flex items-center gap-1.5 text-[13px] text-muted">
          <span aria-hidden className={`size-2.5 rounded-xs ${color}`} />
          {name}
        </span>
      ))}
    >
      <div className="flex h-18 items-end gap-0.5 md:gap-1">
        {bars.map((bar) => {
          const total = bar.info + bar.warning + bar.error;
          const words = `${when(bar.time)}, ${count(total, "line")}, ${count(bar.error, "error")}`;
          return (
            <button
              key={bar.time}
              type="button"
              aria-label={words}
              title={words}
              disabled={total === 0}
              onClick={() => onPick(bar.time, bar.time + size)}
              className="flex h-full min-w-0 flex-1 flex-col justify-end hover:opacity-75"
            >
              {LEVELS.map(([level, , color]) => (
                <span
                  key={level}
                  className={`w-full ${color}`}
                  style={{ height: `${(bar[level] / most) * 100}%` }}
                />
              ))}
            </button>
          );
        })}
      </div>
      <div aria-hidden className="mt-1.5 mb-1.5 flex justify-between text-xs text-muted">
        {[0, 0.25, 0.5, 0.75, 1].map((part) => (
          <span key={part}>{label(from + (to - from) * part)}</span>
        ))}
      </div>
    </Card>
  );
};
