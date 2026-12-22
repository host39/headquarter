import type { HistoryPointDto, HistoryRange } from "@headquarter/contracts";
import { RANGES, toLines, toPath } from "@web/lib/chart";
import type { FC } from "react";

const WIDTH = 120;
const HEIGHT = 24;

type SparklineProps = { points: HistoryPointDto[]; range: HistoryRange; max: number };

/** The shape of a value over time. The number next to it carries the meaning. */
export const Sparkline: FC<SparklineProps> = ({ points, range, max }) => {
  const now = Date.now();
  const lines = toLines(points, now - RANGES[range].milliseconds, now, max);
  return (
    <svg
      viewBox={`0 -1 ${WIDTH} ${HEIGHT + 2}`}
      className="h-6.5 w-30 text-accent"
      aria-hidden="true"
    >
      <path
        d={toPath(lines, WIDTH, HEIGHT)}
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
};
