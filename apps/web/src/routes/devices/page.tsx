import type { DeviceDto, DevicePlatform, TelemetryDto } from "@headquarter/contracts";
import { isAdministrator, useUser } from "@web/auth/session";
import { Button } from "@web/components/Button/Button";
import { Approval } from "@web/components/Device/Approval";
import { DeviceIcon } from "@web/components/Device/DeviceIcon";
import { Reading } from "@web/components/Device/Reading";
import { StatusPill } from "@web/components/Device/StatusPill";
import { Filter, FilterBar } from "@web/components/Filter/FilterBar";
import { Segmented } from "@web/components/Form/Controls";
import { PageHeader } from "@web/components/Layout/PageHeader";
import { Choice } from "@web/components/Menu/Menu";
import { Pill } from "@web/components/Pill";
import { useOpen } from "@web/components/Shell/ShellContext";
import { Loaded } from "@web/components/Suspense/Loaded";
import { DataTable } from "@web/components/Table/DataTable";
import { useDevices, usePersonName, useReports } from "@web/hooks/data";
import { useQueryState } from "@web/hooks/useQueryState";
import { DEVICE_STATUSES, kindName, PLATFORMS, statusOf } from "@web/lib/devices";
import { download, fileName, toCsv } from "@web/lib/download";
import { addresses, asNumber, field, fullestDisk, percent } from "@web/lib/fields";
import { useRowKeys } from "@web/lib/shortcuts";
import { count } from "@web/lib/text";
import { ago } from "@web/lib/time";
import { devicePath } from "@web/routes/path";
import type { FC } from "react";
import { LuArrowUp, LuLayoutGrid, LuList, LuPlus } from "react-icons/lu";
import { Link } from "react-router-dom";

type Reports = Map<string, TelemetryDto>;

const SORTS = { seen: "Last Seen", name: "Name", type: "Type" };
type Sort = keyof typeof SORTS;

const ORDERS: Record<Sort, (a: DeviceDto, b: DeviceDto) => number> = {
  seen: (a, b) => b.lastSeenAt.localeCompare(a.lastSeenAt),
  name: (a, b) => a.name.localeCompare(b.name),
  type: (a, b) => a.platform.localeCompare(b.platform) || a.name.localeCompare(b.name),
};

const VIEWS = {
  list: <LuList key="list" role="img" aria-label="List" />,
  grid: <LuLayoutGrid key="grid" role="img" aria-label="Grid" />,
};

function toRows(devices: DeviceDto[], reports: Reports, personName: (id: unknown) => string) {
  const use = (value: number | undefined) => (value === undefined ? "" : percent(value));
  const rows = devices.map((device) => {
    const report = reports.get(device.id);
    const [local = "", vpn = ""] = addresses(report);
    return [
      device.name,
      kindName(device, report),
      DEVICE_STATUSES[statusOf(device)],
      device.lastSeenAt,
      local,
      vpn,
      use(asNumber(field(report, "health.cpu")?.value)),
      use(asNumber(field(report, "health.memory")?.value)),
      use(fullestDisk(report)?.[1]),
      use(asNumber(field(report, "health.battery")?.value)),
      device.details?.agentVersion ?? "",
      personName(device.ownerId),
    ];
  });
  const heading = [
    "Device",
    "Type",
    "Status",
    "Last Seen",
    "Address",
    "VPN Address",
    "CPU",
    "Memory",
    "Disk",
    "Battery",
    "Agent",
    "Owner",
  ];
  return [heading, ...rows];
}

const Address: FC<{ device: DeviceDto; report: TelemetryDto | undefined }> = ({
  device,
  report,
}) => {
  const [local, vpn] = addresses(report);
  // A device that waits for approval has not reported yet: this is where it called from.
  const shown = local ?? device.details?.address;
  return (
    <>
      <span className="block">{shown ?? <span className="text-muted">Unavailable</span>}</span>
      {report && <span className="block text-xs text-muted">{vpn ? `VPN ${vpn}` : "No VPN"}</span>}
    </>
  );
};

const Agent: FC<{ device: DeviceDto }> = ({ device: { id, name, details } }) => {
  const administrator = isAdministrator(useUser());
  const open = useOpen();
  if (!details) return <span className="text-muted">Unavailable</span>;
  const update = (
    <Pill tone="accent" icon={<LuArrowUp aria-hidden />}>
      Update
    </Pill>
  );
  return (
    <span className="flex flex-col items-start gap-0.5">
      {details.agentVersion}
      {details.needsUpdate && administrator && (
        <button
          type="button"
          aria-label={`Update Agent On ${name}`}
          onClick={() => open({ what: "change", kind: "agent.update", deviceId: id })}
        >
          {update}
        </button>
      )}
      {details.needsUpdate && !administrator && update}
    </span>
  );
};

type ListProps = { devices: DeviceDto[]; reports: Reports };

export const DeviceCard: FC<{ device: DeviceDto; report: TelemetryDto | undefined }> = ({
  device,
  report,
}) => (
  <Link data-row to={devicePath(device.id)} className="flex min-h-11 items-center gap-3">
    <DeviceIcon device={device} report={report} />
    <span className="min-w-0 flex-1">
      <span className="block truncate text-sm font-medium">{device.name}</span>
      <span className="block truncate text-[13px] text-muted">
        {kindName(device, report)} · {ago(device.lastSeenAt)}
      </span>
    </span>
    <StatusPill device={device} />
  </Link>
);

const DeviceList: FC<ListProps> = ({ devices, reports }) => {
  const personName = usePersonName();
  const report = (device: DeviceDto) => reports.get(device.id);
  return (
    <section className="card overflow-hidden">
      <DataTable
        rows={devices}
        rowKey={({ id }) => id}
        columns={[
          {
            label: "Device",
            cell: (device) => (
              <Link data-row to={devicePath(device.id)} className="flex items-center gap-3">
                <DeviceIcon device={device} report={report(device)} />
                <span className="min-w-0">
                  <span className="block text-sm font-medium">{device.name}</span>
                  <span className="block text-xs whitespace-nowrap text-muted">
                    {kindName(device, report(device))}
                  </span>
                </span>
              </Link>
            ),
          },
          { label: "Status", cell: (device) => <StatusPill device={device} /> },
          {
            label: "Last Seen",
            className: "whitespace-nowrap text-muted",
            cell: ({ lastSeenAt }) => ago(lastSeenAt),
          },
          {
            label: "Address",
            className: "whitespace-nowrap",
            cell: (device) => <Address device={device} report={report(device)} />,
          },
          { label: "CPU", cell: (device) => <Reading report={report(device)} id="health.cpu" /> },
          {
            label: "Memory",
            cell: (device) => <Reading report={report(device)} id="health.memory" />,
          },
          { label: "Disk", cell: (device) => <Reading report={report(device)} id="health.disk" /> },
          {
            label: "Battery",
            cell: (device) => <Reading report={report(device)} id="health.battery" />,
          },
          { label: "Agent", cell: (device) => <Agent device={device} /> },
          {
            label: "Owner",
            className: "whitespace-nowrap",
            cell: ({ ownerId }) => (ownerId ? personName(ownerId) : "Nobody"),
          },
        ]}
        card={(device) => <DeviceCard device={device} report={report(device)} />}
      />
    </section>
  );
};

const DeviceGrid: FC<ListProps> = ({ devices, reports }) => (
  <ul className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
    {devices.map((device) => {
      const report = reports.get(device.id);
      return (
        <li key={device.id} className="card p-4">
          <DeviceCard device={device} report={report} />
          <dl className="mt-3 grid grid-cols-3 gap-2 border-t border-divider pt-3 text-[13px]">
            <div>
              <dt className="mb-0.5 text-xs text-muted">CPU</dt>
              <dd>
                <Reading report={report} id="health.cpu" />
              </dd>
            </div>
            <div>
              <dt className="mb-0.5 text-xs text-muted">Memory</dt>
              <dd>
                <Reading report={report} id="health.memory" />
              </dd>
            </div>
            <div>
              <dt className="mb-0.5 text-xs text-muted">Disk</dt>
              <dd>
                <Reading report={report} id="health.disk" />
              </dd>
            </div>
          </dl>
        </li>
      );
    })}
  </ul>
);

const Waiting: FC<{ device: DeviceDto; keys: boolean }> = ({ device, keys }) => {
  const personName = usePersonName();
  const facts = [
    PLATFORMS[device.platform],
    device.details?.address,
    device.readOnly && "Read only",
    `Owner ${personName(device.ownerId)}`,
  ];
  return (
    <section className="mb-3 flex flex-wrap items-center gap-3 rounded-xl border border-line bg-accent-tint px-4 py-3">
      <DeviceIcon device={device} />
      <div className="min-w-48 flex-1">
        <h2 className="font-medium">{device.name} Is Waiting For Approval</h2>
        <p className="text-[13px] text-muted">{facts.filter(Boolean).join(" · ")}</p>
      </div>
      <div className="flex gap-2 max-md:w-full">
        <Approval device={device} keys={keys} />
      </div>
    </section>
  );
};

const DevicesPage: FC = () => {
  const user = useUser();
  const administrator = isAdministrator(user);
  const open = useOpen();
  const query = useDevices();
  const devices = query.data ?? [];
  const reports = useReports(devices);
  const personName = usePersonName();
  const { get, set } = useQueryState();
  useRowKeys();

  const sort: Sort = Object.hasOwn(SORTS, get("sort")) ? (get("sort") as Sort) : "seen";
  const view = get("view") === "grid" ? "grid" : "list";
  const words = get("search").toLowerCase();
  const shown = devices
    .filter(
      (device) =>
        (!get("status") || statusOf(device) === get("status")) &&
        (!get("type") || device.platform === get("type")) &&
        (!get("owner") || device.ownerId === get("owner")) &&
        `${device.name} ${kindName(device, reports.get(device.id))} ${addresses(reports.get(device.id)).join(" ")}`
          .toLowerCase()
          .includes(words)
    )
    .toSorted(ORDERS[sort]);
  const owners = [...new Set(devices.flatMap(({ ownerId }) => ownerId ?? []))];
  const online = devices.filter((device) => statusOf(device) === "online").length;
  const waiting = devices.filter(({ state }) => state === "pending");
  const empty = devices.length === 0 ? "No Devices Yet" : "No Device Matches The Filters";

  return (
    <>
      <PageHeader
        title="Devices"
        note={query.data && `${count(devices.length, "device")} · ${online} online`}
        actions={
          <>
            <Button
              onClick={() =>
                download(
                  fileName("devices", "csv"),
                  "text/csv",
                  toCsv(toRows(shown, reports, personName))
                )
              }
            >
              Export
            </Button>
            {administrator && (
              <Button variant="primary" onClick={() => open({ what: "enroll" })}>
                <LuPlus aria-hidden />
                Enroll Device
              </Button>
            )}
          </>
        }
      />
      {administrator &&
        waiting.map((device, index) => (
          <Waiting key={device.id} device={device} keys={index === 0} />
        ))}
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <FilterBar
          search={{
            label: "Search Devices",
            value: get("search"),
            onChange: (search) => set({ search }),
          }}
        >
          <Filter
            name="Status"
            any="Any"
            value={get("status")}
            options={Object.entries(DEVICE_STATUSES).slice(0, 4)}
            onChange={(status) => set({ status })}
          />
          <Filter
            name="Type"
            any="Any"
            value={get("type")}
            options={Object.entries(PLATFORMS) as [DevicePlatform, string][]}
            onChange={(type) => set({ type })}
          />
          {owners.length > 1 && (
            <Filter
              name="Owner"
              any="Anyone"
              value={get("owner")}
              options={owners.map((id) => [id, personName(id)])}
              onChange={(owner) => set({ owner })}
            />
          )}
        </FilterBar>
        <Choice
          label="Sort By"
          value={sort}
          options={SORTS}
          onChange={(next) => set({ sort: next === "seen" ? "" : next })}
        />
        <span className="hidden md:block">
          <Segmented
            label="View"
            value={view}
            options={VIEWS}
            onChange={(next) => set({ view: next === "list" ? "" : next })}
          />
        </span>
      </div>
      <Loaded of={query} empty={shown.length === 0 && empty}>
        {view === "grid" ? (
          <DeviceGrid devices={shown} reports={reports} />
        ) : (
          <DeviceList devices={shown} reports={reports} />
        )}
      </Loaded>
    </>
  );
};

export default DevicesPage;
