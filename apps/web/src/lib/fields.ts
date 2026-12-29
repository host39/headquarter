// What the fields a device reports are called, and how their values read.

import type { TelemetryDto, TelemetryFieldDto, TelemetryValue } from "@headquarter/contracts";
import { duration } from "@web/lib/time";

export type Row = Record<string, string>;

export const FIELD_NAMES: Record<string, string> = {
  "device.hostname": "Hostname",
  "device.os": "Operating System",
  "device.kernel": "Kernel",
  "device.model": "Model",
  "device.uptime": "Uptime",
  "device.lock": "Lock Status",
  "health.cpu": "CPU",
  "health.memory": "Memory",
  "health.load": "Load",
  "health.load5": "Load Over 5 Minutes",
  "health.swap": "Swap",
  "health.disk": "Storage",
  "health.inodes": "Inodes",
  "health.smart": "Disk Health",
  "health.temperature": "Temperature",
  "health.battery": "Battery",
  "net.addresses": "Addresses",
  "net.dns": "DNS Servers",
  "net.tailnet": "Tailnet",
  "apps.host39": "host39 App Versions",
  "containers.list": "Containers",
  "services.list": "Services In Trouble",
  "router.hosts": "Host Entries",
  "router.routes": "Static Routes",
  "router.leases": "DHCP Leases",
  "router.peers": "WireGuard Peers",
  "router.firewall": "Firewall",
  "logs.journal": "System Journal",
  "logs.docker": "Docker Containers",
  "logs.podman": "Podman Containers",
  "logs.logread": "System Log",
};

export const fieldName = (id: string) => FIELD_NAMES[id] ?? id;

export function field(telemetry: TelemetryDto | undefined, id: string) {
  return telemetry?.fields.find((entry) => entry.id === id);
}

/** Why a field has no value, in words. */
export function missing(entry: TelemetryFieldDto | undefined): string {
  if (!entry) return "Unavailable";
  switch (entry.status) {
    case "deviceOff":
      return "Off On Device";
    case "ownerOff":
      return "Opted Out";
    case "shared":
      return "No Report Yet";
    default:
      return entry.id === "health.battery" ? "None" : "Unavailable";
  }
}

export const asNumber = (value: TelemetryValue | null | undefined) =>
  typeof value === "number" ? value : undefined;

export const asText = (value: TelemetryValue | null | undefined) =>
  typeof value === "string" ? value : undefined;

/** Numbers by name, such as the use of each mount. */
export function asGauges(value: TelemetryValue | null | undefined): [string, number][] {
  if (!value || typeof value !== "object" || Array.isArray(value)) return [];
  return Object.entries(value);
}

export function asRows(value: TelemetryValue | null | undefined): Row[] {
  if (!Array.isArray(value)) return [];
  return value.filter((row): row is Row => typeof row === "object");
}

export function asList(value: TelemetryValue | null | undefined): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((entry): entry is string => typeof entry === "string");
}

export const percent = (value: number) => `${Math.round(value)}%`;
export const degrees = (value: number) => `${Math.round(value)} °C`;

/** `10.0.0.2` of `10.0.0.2/24`. */
export const host = (address: string) => address.split("/")[0] ?? address;

/** What devices report ends up in commands people paste, so only a plain address counts as one. */
const ADDRESS = /^[0-9a-f.:]+$/i;

const isV4 = (address: string) => address.includes(".");

/** What the device's interfaces answer on, IPv4 before IPv6. */
export function interfaces(telemetry: TelemetryDto | undefined): Row[] {
  return asRows(field(telemetry, "net.addresses")?.value)
    .filter(
      // Bridges of container engines are on every Docker host and lead nowhere.
      ({ interface: name = "" }) => !/^(docker|br-[0-9a-f]{12}|veth|podman|cni)/.test(name)
    )
    .toSorted((a, b) => Number(isV4(b.address ?? "")) - Number(isV4(a.address ?? "")));
}

/** The addresses people type: `[local, vpn]`. */
export function addresses(telemetry: TelemetryDto | undefined): [string?, string?] {
  const sorted = interfaces(telemetry);
  const first = (vpn: boolean) => {
    return sorted
      .filter(({ kind }) => (kind !== "local") === vpn)
      .map(({ address = "" }) => host(address))
      .find((address) => ADDRESS.test(address));
  };
  return [first(false), first(true)];
}

/** The fullest mount. */
export function fullestDisk(telemetry: TelemetryDto | undefined): [string, number] | undefined {
  return asGauges(field(telemetry, "health.disk")?.value).toSorted((a, b) => b[1] - a[1])[0];
}

/** What a disk says about itself; a problem counts more than the verdict. */
export const diskHealth = ({ problem, health }: Row): string => problem || health || "Unknown";

const PLURAL = /s$/;

function serviceText({ name, manager, state, restarts }: Row): string[] {
  const source =
    manager === "users" ? "user managers" : (manager?.replace(/^user:/, "user UID ") ?? "system");
  if (!name) return state === "unavailable" ? [`Service status unavailable for ${source}`] : [];
  const service = manager ? `${name} (${source})` : name;
  return state === "failed"
    ? [`${service} failed`]
    : [`${service} restarted, ${restarts} in total`];
}

function rowsText(id: string, rows: Row[]): string {
  if (id === "net.addresses") {
    return rows
      .map(({ address = "", kind }) => `${kind === "local" ? "" : "VPN "}${host(address)}`)
      .join(" · ");
  }
  if (id === "apps.host39") {
    return rows.map(({ name, version }) => `${name} ${version ?? ""}`.trim()).join(", ");
  }
  if (id === "net.tailnet") return rows[0]?.state ?? "";
  if (id === "health.smart") {
    return rows.map((row) => `${row.disk} ${diskHealth(row)}`).join(", ");
  }
  if (id === "services.list") {
    return rows.flatMap(serviceText).join(", ") || "None";
  }
  const name = fieldName(id);
  return `${rows.length} ${rows.length === 1 ? name.replace(PLURAL, "") : name}`;
}

/** A field's value on one line. */
export function valueText(id: string, value: TelemetryValue): string {
  if (typeof value === "number") {
    if (id === "device.uptime") return duration(value);
    return id === "health.load" || id === "health.load5" ? value.toFixed(2) : percent(value);
  }
  if (typeof value === "string") {
    if (id !== "device.lock") return value;
    return { Secured: "Screen Lock On", "Not Secured": "Screen Lock Off" }[value] ?? value;
  }
  if (!Array.isArray(value)) {
    const unit = id === "health.temperature" ? degrees : percent;
    return Object.entries(value)
      .map(([name, number]) => `${name} ${unit(number)}`)
      .join(", ");
  }
  const rows = asRows(value);
  return rows.length > 0 ? rowsText(id, rows) : asList(value).join(", ") || "None";
}
