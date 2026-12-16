import { PageTitle } from "@web/components/Layout/PageTitle";
import { kinds } from "@web/model";
import { csv, usePortal, usePreference } from "@web/portal";
import { EnrollButton } from "@web/routes/devices/enroll";
import { useDeviceKeys } from "@web/routes/devices/keys";
import { Review } from "@web/routes/home/page";
import { DeviceIcon, Filter, Header, MetricBar, Pill } from "@web/ui";
import { Funnel, LayoutGrid, Menu } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import "@web/routes/devices/devices.css";

const columns = [
  "Device",
  "Status",
  "Last Seen",
  "Address",
  "CPU",
  "Memory",
  "Disk",
  "Battery",
  "Agent",
  "Owner",
];
export function Devices() {
  const { devices } = usePortal();
  const [params] = useSearchParams();

  const [status, setStatus] = useState("Any");
  const [kind, setKind] = useState("Any");
  const [owner, setOwner] = useState("Anyone");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState("Last Seen");
  const [grid, setGrid] = usePreference("grid", false);
  const [selected, setSelected] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const current = devices.filter(
    (device) =>
      (status === "Any" || device.status === status) &&
      (kind === "Any" || device.kind === kind) &&
      (owner === "Anyone" || device.owner === owner) &&
      [
        device.name,
        device.kind,
        device.owner,
        device.status,
        device.version,
        ...device.network.map((row) => row.address),
      ].some((value) => value.toLowerCase().includes(query.trim().toLowerCase()))
  );
  if (sort !== "Last Seen")
    current.sort((left, right) =>
      sort === "Device"
        ? left.name.localeCompare(right.name)
        : left.status.localeCompare(right.status)
    );
  const pending = current.find((device) => device.status === "Pending Approval");
  useEffect(() => {
    if (params.has("filter")) input.current?.focus();
  }, [params]);
  useDeviceKeys(
    current,
    current.find((device) => device.id === selected),
    input
  );
  function exportDevices() {
    csv("devices.csv", [
      columns,
      ...current.map((item) => [
        item.name,
        item.status,
        item.seen,
        item.network.map((row) => row.address).join(" "),
        ...[item.cpu, item.memory, item.disk, item.battery].map(String),
        item.version,
        item.owner,
      ]),
    ]);
  }
  return (
    <>
      <PageTitle page="Devices" />
      <Header
        title="Devices"
        meta={`${current.length} devices · ${current.filter((row) => row.status === "Online").length} online`}
      >
        <div className="row desktop-only">
          <button type="button" className="btn" onClick={exportDevices}>
            Export
          </button>
          <EnrollButton />
        </div>
      </Header>
      {pending && (
        <section className="between approval desktop-only">
          <div className="row">
            <DeviceIcon device={pending} />
            <span>
              <strong>{pending.name} Is Waiting For Approval</strong>
              <small>
                {pending.kind} · {pending.network[0]?.address} · Read only · Token created by{" "}
                {pending.owner}
              </small>
            </span>
          </div>
          <Review device={pending} />
        </section>
      )}
      <div className="row inventory-tools">
        <div className="filters row">
          <Funnel size={14} />
          <Filter
            label="Status"
            value={status}
            options={["Any", ...new Set(devices.map((device) => device.status))]}
            onChange={setStatus}
          />
          <Filter label="Type" value={kind} options={["Any", ...kinds]} onChange={setKind} />
          <Filter
            label="Owner"
            value={owner}
            options={["Anyone", ...new Set(devices.map((device) => device.owner))]}
            onChange={setOwner}
          />
          <input
            ref={input}
            aria-label="Filter devices"
            value={query}
            placeholder="Add Filter"
            onChange={(event) => setQuery(event.target.value)}
          />
        </div>
        <select
          className="desktop-only"
          aria-label="Sort devices"
          value={sort}
          onChange={(event) => setSort(event.target.value)}
        >
          <option>Last Seen</option>
          <option>Device</option>
          <option>Status</option>
        </select>
        <div className="segments desktop-only">
          <button
            type="button"
            aria-label="List view"
            aria-pressed={!grid}
            onClick={() => setGrid(false)}
          >
            <Menu size={14} />
          </button>
          <button
            type="button"
            aria-label="Grid view"
            aria-pressed={grid}
            onClick={() => setGrid(true)}
          >
            <LayoutGrid size={14} />
          </button>
        </div>
      </div>
      <section className={`inventory ${grid ? "cards" : ""}`}>
        <div className="inventory-row inventory-head">
          {columns.map((column) => (
            <span key={column}>{column}</span>
          ))}
        </div>
        {current.map((device) => (
          <Link
            key={device.id}
            id={`device-${device.id}`}
            to={`/devices/${device.id}`}
            className="inventory-row"
            onFocus={() => setSelected(device.id)}
          >
            <div className="row">
              <DeviceIcon device={device} />
              <div>
                <strong>{device.name}</strong>
                <small>
                  {device.kind}
                  <span> · {device.seen}</span>
                </small>
              </div>
            </div>
            <span>
              <Pill value={device.status} />
            </span>
            <span className="muted">{device.seen}</span>
            <span>
              {device.network[0]?.address ?? "Unavailable"}
              <small>{device.network[1] ? `VPN ${device.network[1].address}` : "No VPN"}</small>
            </span>
            {(["cpu", "memory", "disk", "battery"] as const).map((key) => (
              <div key={key}>
                <MetricBar value={device[key]} />
              </div>
            ))}
            <span>
              {device.version}
              {device.version !== "0.3.1" && (
                <small>
                  <Pill value="Update" />
                </small>
              )}
            </span>
            <span>{device.owner}</span>
          </Link>
        ))}
      </section>
      {!current.length && (
        <div className="panel empty">
          No devices match these filters.
          <button
            type="button"
            className="btn"
            onClick={() => {
              setQuery("");
              setStatus("Any");
              setOwner("Anyone");
              setKind("Any");
            }}
          >
            Clear Filters
          </button>
        </div>
      )}
    </>
  );
}
