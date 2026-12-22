import type { TelemetryDto } from "@headquarter/contracts";
import { Meter } from "@web/components/Table/Meter";
import { DISK_WARNING } from "@web/lib/devices";
import { asNumber, field, fullestDisk, missing, percent } from "@web/lib/fields";
import type { FC } from "react";
import { LuClock } from "react-icons/lu";

type ReadingProps = {
  /** Nothing while it loads, and for a device the person may not read. */
  report: TelemetryDto | undefined;
  id: "health.cpu" | "health.memory" | "health.disk" | "health.battery";
};

/** A percentage with its bar, the last one of a quiet device, or why there is none. */
export const Reading: FC<ReadingProps> = ({ report, id }) => {
  if (!report) return <span className="text-muted">Unavailable</span>;
  const entry = field(report, id);
  const value = id === "health.disk" ? fullestDisk(report)?.[1] : asNumber(entry?.value);
  if (value === undefined) return <span className="text-muted">{missing(entry)}</span>;
  if (entry?.stale) {
    return (
      <span className="inline-flex items-center gap-1.5 text-degraded-fg">
        <LuClock aria-hidden />
        <span className="sr-only">Old value</span>
        {percent(value)}
      </span>
    );
  }
  return <Meter value={value} warn={id === "health.disk" && value >= DISK_WARNING} />;
};
