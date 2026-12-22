import { percent } from "@web/lib/fields";
import type { FC } from "react";

type MeterProps = { value: number; warn?: boolean; wide?: boolean };

/** A bar and its number. The number carries the meaning, so the bar is hidden from readers. */
export const Meter: FC<MeterProps> = ({ value, warn, wide }) => (
  <span className={`inline-flex items-center gap-2 ${wide ? "w-full" : ""}`}>
    <span
      aria-hidden
      className={`h-1.5 overflow-hidden rounded-full bg-track ${wide ? "min-w-16 flex-1" : "w-7.5"}`}
    >
      <span
        className={`block h-full rounded-full ${warn ? "bg-degraded" : "bg-accent"}`}
        style={{ width: `${Math.min(100, Math.max(0, value))}%` }}
      />
    </span>
    <span className="tabular-nums">{percent(value)}</span>
  </span>
);
