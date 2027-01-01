import type {
  DeviceDto,
  HistoryRange,
  TelemetryDto,
  TelemetryFieldDto,
} from "@headquarter/contracts";
import { Card, Fact } from "@web/components/Card/Card";
import { Chart } from "@web/components/Chart/Chart";
import { Sparkline } from "@web/components/Chart/Sparkline";
import { ContainerFirewall } from "@web/components/Device/FirewallTab";
import { PalladiumLink } from "@web/components/Device/PalladiumLink";
import { Segmented } from "@web/components/Form/Controls";
import { Choice } from "@web/components/Menu/Menu";
import { Pill } from "@web/components/Pill";
import { DataTable } from "@web/components/Table/DataTable";
import { Meter } from "@web/components/Table/Meter";
import { useHistory } from "@web/hooks/data";
import { ceiling, rangeNames, rangeShorts } from "@web/lib/chart";
import { DISK_WARNING } from "@web/lib/devices";
import {
  asGauges,
  asList,
  asNumber,
  asRows,
  asText,
  degrees,
  diskHealth,
  field,
  fieldName,
  host,
  interfaces,
  missing,
  percent,
  type Row,
  valueText,
} from "@web/lib/fields";
import { count } from "@web/lib/text";
import { type FC, useState } from "react";

type TabProps = { device: DeviceDto; report: TelemetryDto | undefined };

const NETWORKS: Record<string, string> = {
  local: "Local Network",
  wireguard: "WireGuard VPN",
  tailscale: "Tailscale VPN",
  vpn: "Other VPN",
};

/** How the numbers of a field read, and where its axis ends. */
function scale(id: string, highest: number): { format: (value: number) => string; max: number } {
  if (id === "health.temperature") return { format: degrees, max: Math.max(100, ceiling(highest)) };
  if (id === "health.load" || id === "health.load5") {
    return { format: (value) => String(Number(value.toFixed(2))), max: ceiling(highest) };
  }
  return { format: percent, max: 100 };
}

type FieldChartsProps = {
  deviceId: string;
  entry: TelemetryFieldDto | undefined;
  range: HistoryRange;
  second?: boolean;
};

/** The history of a field: one chart, or one for each mount or sensor. */
const FieldCharts: FC<FieldChartsProps> = ({ deviceId, entry, range, second }) => {
  const id = entry?.id ?? "";
  const shared = entry?.status === "shared";
  const { data } = useHistory(deviceId, id, range, shared);
  if (!entry || !shared) return null;
  const gauges = new Map(asGauges(entry.value));
  const now = (instance: string | null) =>
    instance === null ? asNumber(entry.value) : gauges.get(instance);
  const series = data?.series.length ? data.series : [{ instance: null, points: [] }];
  const highest = Math.max(
    0,
    ...series.flatMap(({ points }) => points.map(({ maximum }) => maximum))
  );
  const { format, max } = scale(id, highest);
  return series.map(({ instance, points }) => {
    const value = now(instance);
    return (
      <Chart
        key={instance ?? id}
        name={instance === null ? fieldName(id) : `${fieldName(id)} ${instance}`}
        note={value === undefined ? undefined : `Now ${format(value)}`}
        points={points}
        range={range}
        max={max}
        format={format}
        second={second}
      />
    );
  });
};

const DiskCard: FC<TabProps> = ({ device, report }) => {
  const [range, setRange] = useState<HistoryRange>("7d");
  const entry = field(report, "health.disk");
  const mounts = asGauges(entry?.value).toSorted(([a], [b]) => a.localeCompare(b));
  const { data } = useHistory(device.id, "health.disk", range, entry?.status === "shared");
  const trend = (mount: string) => (
    <Sparkline
      points={data?.series.find(({ instance }) => instance === mount)?.points ?? []}
      range={range}
      max={100}
    />
  );
  return (
    <Card
      title={device.platform === "android" ? "Storage" : "Disk Per Mount"}
      actions={<Choice label="Time" value={range} options={rangeNames} onChange={setRange} />}
    >
      {mounts.length === 0 ? (
        <p className="px-4 py-8 text-center text-muted">{missing(entry)}</p>
      ) : (
        <DataTable
          rows={mounts}
          rowKey={([mount]) => mount}
          columns={[
            { label: "Mount", cell: ([mount]) => <span className="text-sm">{mount}</span> },
            {
              label: "Used",
              className: "w-1/2",
              cell: ([, used]) => <Meter wide value={used} warn={used >= DISK_WARNING} />,
            },
            { label: "Trend", cell: ([mount]) => trend(mount) },
          ]}
          card={([mount, used]) => (
            <>
              <p className="mb-1.5 font-medium">{mount}</p>
              <Meter wide value={used} warn={used >= DISK_WARNING} />
            </>
          )}
        />
      )}
    </Card>
  );
};

const NetworkCard: FC<{ report: TelemetryDto | undefined }> = ({ report }) => {
  const rows = interfaces(report);
  const dns = field(report, "net.dns");
  const [tailnet] = asRows(field(report, "net.tailnet")?.value);
  return (
    <Card title="Network" padded>
      {rows.length === 0 && <Fact name="Addresses">{missing(field(report, "net.addresses"))}</Fact>}
      {rows.map(({ interface: name, address = "", kind = "" }) => (
        <div key={`${name} ${address}`} className="list-row justify-between">
          <div className="min-w-0">
            <p className="font-medium break-all">{host(address)}</p>
            <p className={`text-xs ${kind === "local" ? "text-muted" : "text-accent"}`}>
              {NETWORKS[kind] ?? kind}
            </p>
          </div>
          <code className="rounded bg-neutral-tint px-1.5 py-0.5 font-mono text-xs">{name}</code>
        </div>
      ))}
      <Fact name="DNS Servers">{asList(dns?.value).join(", ") || missing(dns)}</Fact>
      {tailnet && (
        <Fact name="Tailnet">{[tailnet.name, tailnet.state].filter(Boolean).join(" · ")}</Fact>
      )}
      {tailnet?.exit && (
        <Fact name="Exit Node">
          {[tailnet.exit, tailnet.exit_state].filter(Boolean).join(" · ")}
        </Fact>
      )}
    </Card>
  );
};

const HealthCard: FC<{ report: TelemetryDto | undefined }> = ({ report }) => {
  const line = (id: string) => {
    const entry = field(report, id);
    if (!entry || entry.status === "notSupported") return null;
    return (
      <Fact key={id} name={fieldName(id)}>
        {entry.value === null ? (
          <span className="text-muted">{missing(entry)}</span>
        ) : (
          valueText(id, entry.value)
        )}
      </Fact>
    );
  };
  const temperature = field(report, "health.temperature");
  const sensors = asGauges(temperature?.value);
  const disks = asRows(field(report, "health.smart")?.value);
  const containers = asRows(field(report, "containers.list")?.value);
  const running = containers.filter(({ state }) => state === "running").length;
  return (
    <Card title="Health" padded>
      {line("device.uptime")}
      {line("health.load")}
      {sensors.length === 0
        ? line("health.temperature")
        : sensors.map(([sensor, value]) => (
            <Fact key={sensor} name={sensor}>
              {degrees(value)}
            </Fact>
          ))}
      {line("health.swap")}
      {disks.length === 0
        ? line("health.smart")
        : disks.map((disk) => (
            <Fact key={disk.disk} name={`Disk ${disk.disk}`}>
              {diskHealth(disk)}
            </Fact>
          ))}
      {line("health.battery")}
      {line("device.lock")}
      {containers.length > 0 && (
        <Fact name="Containers">
          {containers.length}, {running} Running
        </Fact>
      )}
      {line("services.list")}
    </Card>
  );
};

export const OverviewTab: FC<TabProps> = ({ device, report }) => {
  const [range, setRange] = useState<HistoryRange>("24h");
  const [cpu, memory] = [field(report, "health.cpu"), field(report, "health.memory")];
  const charts = [cpu, memory].filter((entry) => entry?.status === "shared");
  const apps = asRows(field(report, "apps.host39")?.value);
  const limited = device.details?.background && !device.details.background.exempt;
  const { platform } = device;
  return (
    <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_20rem]">
      <div className="grid min-w-0 gap-5">
        <Card
          title={platform === "android" ? "Memory" : "CPU And Memory"}
          actions={
            <Segmented label="Time" value={range} options={rangeShorts} onChange={setRange} />
          }
        >
          {charts.length === 0 ? (
            <p className="px-4 py-8 text-center text-muted">{missing(memory)}</p>
          ) : (
            <div className="grid gap-x-5 gap-y-6 p-4 md:grid-cols-[repeat(auto-fit,minmax(20rem,1fr))]">
              <FieldCharts deviceId={device.id} entry={cpu} range={range} />
              <FieldCharts deviceId={device.id} entry={memory} range={range} second />
            </div>
          )}
        </Card>
        <DiskCard device={device} report={report} />
      </div>
      <div className="grid min-w-0 gap-5">
        {limited && (
          <p className="rounded-xl bg-degraded-tint px-4 py-3 text-[13px] text-degraded-fg">
            Reports Limited By The Battery Settings Of The Phone
          </p>
        )}
        <NetworkCard report={report} />
        <HealthCard report={report} />
        {apps.length > 0 && (
          <Card title="host39 Apps" padded>
            {apps.map(({ name = "", version }) => (
              <Fact key={name} name={name}>
                {version}
              </Fact>
            ))}
          </Card>
        )}
      </div>
    </div>
  );
};

/** Every number the hub keeps for the device, over the same time. */
export const HistoryTab: FC<TabProps> = ({ device, report }) => {
  const [range, setRange] = useState<HistoryRange>("7d");
  const kept = report?.fields.filter(
    ({ status, history, category }) =>
      status === "shared" && history !== "latest" && category === "health"
  );
  return (
    <Card
      title="History"
      actions={<Segmented label="Time" value={range} options={rangeShorts} onChange={setRange} />}
    >
      {kept?.length === 0 && <p className="px-4 py-8 text-center text-muted">No History Is Kept</p>}
      <div className="grid gap-x-5 gap-y-7 p-4 md:grid-cols-[repeat(auto-fit,minmax(20rem,1fr))]">
        {kept?.map((entry) => (
          <FieldCharts key={entry.id} deviceId={device.id} entry={entry} range={range} />
        ))}
      </div>
    </Card>
  );
};

export const ContainersTab: FC<TabProps> = ({ device, report }) => {
  const entry = field(report, "containers.list");
  const rows = asRows(entry?.value).toSorted((a, b) => (a.name ?? "").localeCompare(b.name ?? ""));
  const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
  const state = ({ state: value = "", health }: Row) =>
    value === "running" && health && health !== "healthy" ? (
      <Pill tone="degraded">{capital(health)}</Pill>
    ) : (
      <Pill tone={value === "running" ? "up" : "neutral"}>{capital(value)}</Pill>
    );
  return (
    <div className="space-y-4">
      <Card
        title="Containers"
        note={entry?.status === "shared" ? count(rows.length, "container") : undefined}
        actions={
          device.online && device.palladium?.browserUrl ? (
            <PalladiumLink device={device} />
          ) : undefined
        }
      >
        {rows.length === 0 ? (
          <p className="px-4 py-8 text-center text-muted">
            {entry?.status === "shared" ? "No Containers" : missing(entry)}
          </p>
        ) : (
          <DataTable
            rows={rows}
            // Rootful and rootless Podman may each have a container of one name.
            rowKey={(row) => `${rows.indexOf(row)} ${row.name}`}
            columns={[
              {
                label: "Name",
                cell: ({ name }) => <span className="text-sm font-medium">{name}</span>,
              },
              { label: "State", cell: state },
              {
                label: "Image",
                className: "font-mono break-all text-muted",
                cell: ({ image }) => image,
              },
              {
                label: "Engine",
                cell: ({ engine }) => (engine === "podman" ? "Podman" : "Docker"),
              },
              { label: "Restarts", cell: ({ restarts }) => restarts || "0" },
            ]}
            card={(row) => (
              <div className="flex items-center gap-3">
                <div className="min-w-0 flex-1">
                  <p className="font-medium">{row.name}</p>
                  <p className="text-[13px] break-all text-muted">{row.image}</p>
                </div>
                {state(row)}
              </div>
            )}
          />
        )}
      </Card>
      <ContainerFirewall device={device} />
    </div>
  );
};

/** `Debian 13 · x86_64 · ...` for the line under the device's name. */
export function systemText(report: TelemetryDto | undefined): (string | undefined)[] {
  return ["device.os", "device.model"].map((id) => asText(field(report, id)?.value));
}
