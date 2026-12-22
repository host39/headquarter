import type { DeviceDto, HistoryRange, TelemetryDto } from "@headquarter/contracts";
import { Card } from "@web/components/Card/Card";
import { Sparkline } from "@web/components/Chart/Sparkline";
import { DeviceIcon } from "@web/components/Device/DeviceIcon";
import { Reading } from "@web/components/Device/Reading";
import { StatusPill } from "@web/components/Device/StatusPill";
import { Choice } from "@web/components/Menu/Menu";
import { DataTable } from "@web/components/Table/DataTable";
import { useHistory } from "@web/hooks/data";
import { rangeNames } from "@web/lib/chart";
import { kindName } from "@web/lib/devices";
import { field, missing } from "@web/lib/fields";
import { count } from "@web/lib/text";
import { ago } from "@web/lib/time";
import path, { devicePath } from "@web/routes/path";
import { type FC, useState } from "react";
import { Link } from "react-router-dom";

const SHOWN = 6;

const Cpu: FC<{ report: TelemetryDto | undefined; range: HistoryRange }> = ({ report, range }) => {
  const entry = field(report, "health.cpu");
  const shared = entry?.status === "shared";
  const { data } = useHistory(report?.deviceId ?? "", "health.cpu", range, shared);
  if (!shared) {
    return <span className="text-muted">{report ? missing(entry) : "Unavailable"}</span>;
  }
  return <Sparkline points={data?.series[0]?.points ?? []} range={range} max={100} />;
};

type GlanceCardProps = { devices: DeviceDto[]; reports: Map<string, TelemetryDto> };

export const GlanceCard: FC<GlanceCardProps> = ({ devices, reports }) => {
  const [range, setRange] = useState<HistoryRange>("24h");
  const active = devices.filter(({ state }) => state === "active");
  const shown = active
    .toSorted((a, b) => Number(b.online) - Number(a.online) || a.name.localeCompare(b.name))
    .slice(0, SHOWN);
  return (
    <Card
      title="Devices At A Glance"
      actions={<Choice label="Time" value={range} options={rangeNames} onChange={setRange} />}
    >
      <DataTable
        rows={shown}
        rowKey={({ id }) => id}
        columns={[
          {
            label: "Device",
            cell: (device) => (
              <Link
                data-row
                to={devicePath(device.id)}
                className="flex items-center gap-2.5 text-sm font-medium"
              >
                <DeviceIcon device={device} report={reports.get(device.id)} />
                {device.name}
              </Link>
            ),
          },
          { label: "Status", cell: (device) => <StatusPill device={device} /> },
          {
            label: "Last Seen",
            className: "text-muted whitespace-nowrap",
            cell: ({ lastSeenAt }) => ago(lastSeenAt),
          },
          { label: "CPU", cell: ({ id }) => <Cpu report={reports.get(id)} range={range} /> },
          {
            label: "Memory",
            cell: ({ id }) => <Reading report={reports.get(id)} id="health.memory" />,
          },
        ]}
        card={(device) => (
          <Link data-row to={devicePath(device.id)} className="flex items-center gap-3">
            <DeviceIcon device={device} report={reports.get(device.id)} />
            <span className="min-w-0 flex-1">
              <span className="block truncate font-medium">{device.name}</span>
              <span className="block text-[13px] text-muted">
                {kindName(device, reports.get(device.id))} · {ago(device.lastSeenAt)}
              </span>
            </span>
            <StatusPill device={device} />
          </Link>
        )}
      />
      <p className="border-t border-divider px-4 py-2.5">
        <Link to={path.devices} className="text-link">
          View All {count(devices.length, "Device")}
        </Link>
      </p>
    </Card>
  );
};
