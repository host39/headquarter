import type { Access, App, Device, EventRecord, LogLine, Workspace } from "#model";

function app(
  id: string,
  name: string,
  host: string,
  access: Access,
  health = "/health",
  days = 7,
  device = "c02",
  status: App["status"] = "Up"
): App {
  return {
    id,
    name,
    icon: id,
    address: `https://${host}.lab.home`,
    access,
    health,
    newTab: true,
    status,
    pinned: false,
    logs: days
      ? {
          device,
          target: id,
          source: device === "nas" ? "Podman Container" : "Docker Container",
          days,
        }
      : null,
  };
}
const apps = [
  app("milestones", "Milestones", "milestones", "Signed-In Users"),
  app("habits", "Habits", "habits", "Signed-In Users"),
  app("immich", "Immich", "photos", "Signed-In Users", "/api/server/ping", 30),
  app("nextcloud", "Nextcloud", "cloud", "Signed-In Users", "/status.php", 14, "nas"),
  app("jellyfin", "Jellyfin", "media", "Public", "/health", 14, "nas"),
  app("home-assistant", "Home Assistant", "ha", "Managers", "/manifest.json"),
  app("adguard-home", "AdGuard Home", "dns", "Administrators", "/login.html"),
  app("beats", "Beats", "beats", "Public"),
  app("copilot", "Copilot", "copilot", "Signed-In Users"),
  app("forgejo", "Forgejo", "git", "Signed-In Users", "/api/healthz", 14),
  app("grafana", "Grafana", "grafana", "Administrators", "/api/health", 0, "c02", "Degraded"),
  app("paperless-ngx", "Paperless-ngx", "docs", "Managers", "/accounts/login/", 30, "nas", "Down"),
  app("rolodex", "Rolodex", "rolodex", "Managers"),
  app("uptime-kuma", "Uptime Kuma", "status", "Public", "/", 0),
  app("vaultwarden", "Vaultwarden", "vault", "Signed-In Users", "/alive", 90),
  app("wikilab", "Wikilab", "wiki", "Public"),
].map((item, index) => ({ ...item, pinned: index < 6 }));

const person = "John Doe";
function series(current: Device["cpu"], seed: number, spread = 5) {
  if (typeof current !== "number") return [];
  const values = Array.from({ length: 180 }, (_, i) =>
    Math.max(
      1,
      Math.round(
        current +
          spread *
            (Math.sin(i * 0.42 + seed) + 0.55 * Math.sin(i * 0.91) + 0.4 * Math.sin(2.32 * i))
      )
    )
  );
  values[values.length - 1] = current;
  return values;
}
function device(
  id: string,
  name: string,
  kind: Device["kind"],
  address: number,
  seen: string,
  cpu: Device["cpu"],
  memory: Device["memory"],
  disk: Device["disk"],
  extra: Partial<Device> = {}
): Device {
  const network = [
    {
      address: `10.0.0.${address}`,
      kind: "Local Network",
      port: kind.startsWith("Android") ? "wlan0" : "eth0",
    },
  ];
  if (![3, 61, 25].includes(address))
    network.push({ address: `10.39.0.${address}`, kind: "WireGuard VPN", port: "wg0" });
  if (id === "c02")
    network.push({ address: "100.71.12.4", kind: "Tailscale VPN", port: "tailscale0" });
  return {
    id,
    name,
    kind,
    owner: person,
    status: "Online",
    version: "0.3.1",
    network,
    hosts: [],
    router: {},
    seen,
    cpu,
    memory,
    disk,
    battery: "None",
    system: kind.startsWith("Android")
      ? "Android 16"
      : kind.startsWith("OpenWrt")
        ? "OpenWrt 25.12"
        : "Debian 13",
    writable: false,
    dns: "10.0.0.1",
    history: {
      CPU: series(cpu, address, Math.min(7, Number(cpu) / 2)),
      Memory: series(memory, address, 1.5),
      Disk: series(disk, address, 0.65),
      Battery: series(extra.battery ?? "None", address, 2),
    },
    mounts: [],
    health: {},
    versions: {},
    containers: [],
    ...extra,
  };
}
const devices: Device[] = [
  device("c02", "C02", "Linux Server", 2, "Now", 18, 62, 54, {
    system: "Debian 13 · x86_64",
    writable: true,
    dns: "10.0.0.1, 10.0.0.2",
    mounts: [
      { mount: "/", device: "nvme0n1p2 · ext4", used: 54, space: "128 of 238 GB" },
      { mount: "/srv", device: "md0 · ext4", used: 71, space: "2.8 of 3.9 TB" },
      { mount: "/var/lib/docker", device: "nvme0n1p3 · ext4", used: 38, space: "76 of 200 GB" },
      { mount: "/boot/efi", device: "nvme0n1p1 · vfat", used: 6, space: "31 of 511 MB" },
    ],
    health: { Uptime: "41 Days", "CPU Temperature": "48 °C", "NVMe Temperature": "41 °C" },
    versions: {
      "Headquarter Hub": "0.3.1",
      "Headquarter Agent": "0.3.1",
      Milestones: "1.4.0",
      Wikilab: "0.8.2",
    },
    containers: [
      "milestones",
      "habits",
      "immich-server",
      "immich-postgres",
      "home-assistant",
      "adguard-home",
      "beats",
      "copilot",
      "forgejo",
      "grafana",
      "rolodex",
      "uptime-kuma",
      "vaultwarden",
      "wikilab",
    ].map((name) => ({
      name,
      image: name === "immich-postgres" ? "postgres:17" : `lab/${name}:stable`,
      state: name === "immich-postgres" ? "Restarting" : "Running",
      restarts: name === "immich-postgres" ? 3 : 0,
    })),
  }),
  device("nas", "NAS", "Linux Server", 30, "1 min ago", 9, 48, 81, {
    mounts: [{ mount: "/srv", device: "md0 · ext4", used: 81, space: "3.2 of 4 TB" }],
    containers: ["jellyfin", "nextcloud", "paperless-ngx"].map((name) => ({
      name,
      image: `lab/${name}:stable`,
      state: "Running",
      restarts: 0,
    })),
  }),
  device("pi", "Pi Garage", "Raspberry Pi", 21, "3 min ago", 7, 41, 33, {
    version: "0.3.0",
    system: "Raspberry Pi OS",
  }),
  device("gateway", "Gateway", "OpenWrt Router", 1, "Now", 4, 58, 37, {
    writable: true,
    dns: "10.0.0.2",
  }),
  device("attic", "Attic AP", "OpenWrt Router", 3, "2 min ago", 2, 44, 29),
  device("pixel", "John's Pixel", "Android Phone", 54, "6 min ago", "Unavailable", 67, 72, {
    battery: 64,
    health: { "Lock Status": "Screen Lock On", Location: "Opted Out" },
    versions: { Headquarter: "0.3.1", Habits: "0.9.2" },
  }),
  device(
    "kitchen",
    "Kitchen Tablet",
    "Android Tablet",
    61,
    "2 hours ago",
    "Unavailable",
    "Stale",
    "Stale",
    { battery: "Stale", owner: "Sam Doe", version: "0.2.9", status: "Stale", dns: "Stale" }
  ),
  device(
    "office",
    "Office Desktop",
    "Linux Desktop",
    40,
    "Yesterday, 23:10",
    "Unavailable",
    "Unavailable",
    "Unavailable",
    { owner: "Sam Doe", status: "Offline", dns: "Stale" }
  ),
  device(
    "living",
    "Living Room Pi",
    "Raspberry Pi",
    25,
    "12 min ago",
    "Unavailable",
    "Unavailable",
    "Unavailable",
    { status: "Pending Approval", dns: "Unavailable", system: "Unavailable" }
  ),
];
function event(
  time: string,
  device: string,
  action: string,
  outcome: EventRecord["outcome"],
  reason = "",
  actor = person
): EventRecord {
  return { time, device, action, outcome, reason, person: actor };
}
const activity = [
  event(
    "Today, 15:42",
    "Gateway",
    "Add host entry wikilab.lab.home",
    "Failed",
    "uci commit returned exit code 1"
  ),
  event("Today, 15:40", "Gateway", "Add host entry milestones.lab.home", "Applied"),
  event("Today, 15:31", "Living Room Pi", "Created enrollment token, expires in 1 hour", "Done"),
  event("Today, 15:30", "C02", "Copied SSH command", "Done"),
  event(
    "Today, 11:05",
    "Attic AP",
    "Change DNS server to 10.0.0.1",
    "Refused",
    "Changes are off on this device",
    "Alex Doe"
  ),
  event("Today, 10:58", "Pi Garage", "Update agent to 0.3.1", "Queued", "Waiting for the device"),
  event("Today, 09:02", "Headquarter", "Signed in", "Done", "", "Sam Doe"),
  event("Mon, 18:20", "Gateway", "Add static route 10.40.0.0/24", "Applied"),
  event("Mon, 09:12", "C02", "Update agent to 0.3.1", "Applied"),
  event(
    "Sun, 21:47",
    "Kitchen Tablet",
    "Turned off location sharing",
    "Policy Change",
    "",
    "Sam Doe"
  ),
  event("Sun, 12:10", "Headquarter", "Changed role of Alex Doe to Manager", "Done"),
  event("Sat, 16:33", "Attic AP", "Approved device", "Done"),
  event("Sat, 16:20", "Old Laptop", "Revoked device", "Done"),
  event("Fri, 10:05", "Hub", "Changed listener binding to Private Ranges Only", "Done"),
];
const messages: [string, string, string, LogLine["level"], string][] = [
  [
    "c02",
    "Immich",
    "docker · immich-server",
    "Error",
    "Error: connect ECONNREFUSED 172.18.0.4:5432 (database connection lost)",
  ],
  [
    "c02",
    "Immich",
    "docker · immich-postgres",
    "Warning",
    "Database system was interrupted, recovery in progress",
  ],
  [
    "c02",
    "C02",
    "journal · docker.service",
    "Info",
    "Container immich-postgres restarted by restart policy unless-stopped",
  ],
  [
    "c02",
    "C02",
    "journal · kernel",
    "Error",
    "Out of memory: Killed process 41213 (postgres) total-vm:2148320kB",
  ],
  ["nas", "NAS", "journal · kernel", "Warning", "Mount /srv usage exceeded 80%"],
  ["nas", "Jellyfin", "podman · jellyfin", "Info", "Library refresh completed"],
  ["gateway", "Gateway", "logread · dnsmasq", "Info", "DHCP lease renewed for pi-garage.lab.home"],
  ["c02", "C02", "journal · systemd", "Info", "Finished daily cleanup of temporary directories"],
  ["pi", "Pi Garage", "journal · systemd", "Info", "Started time synchronization service"],
];
function config(device: Device) {
  const journal = {
    name: "System Journal",
    description: "journalctl · all units",
    enabled: true,
    days: 14,
    minimum: "Info And Above",
  };
  const sources = [journal];
  if (device.containers.length) {
    for (const engine of ["Docker", "Podman"]) {
      const installed = (device.id === "nas") === (engine === "Podman");
      sources.push({
        name: `${engine} Containers`,
        description: installed ? `${device.containers.length} containers` : "Not Installed",
        enabled: installed,
        days: 7,
        minimum: "All Levels",
      });
    }
  }
  if (device.id === "c02")
    sources.push({
      name: "Log Files",
      description: "/var/log/nginx/*.log",
      enabled: true,
      days: 30,
      minimum: "All Levels",
    });
  return { stored: device.id === "c02" ? "2.1 GB" : "Unavailable", sources };
}

export function sample(): Workspace {
  const logs = Array.from({ length: 270 }, (_, index) => {
    const [device, source, origin, level, message] =
      messages[index < 9 ? index : index % 11 === 0 ? index % 9 : 5 + (index % 4)];
    return {
      device,
      source,
      origin,
      level,
      message,
      time:
        Date.now() -
        index * (index < 9 ? 1000 : 17000) +
        Math.round(index < 9 ? 0 : Math.sin(index) * 7000),
    };
  });
  const notices: Record<string, Device["notice"]> = {
    living: {
      status: "Pending Approval",
      description: "Enrolled 12 min ago by John Doe. Read only.",
    },
    kitchen: { status: "Stale", description: "Last report 2 hours ago. Battery was 18%." },
    gateway: { status: "Failed", description: "Host entry wikilab.lab.home did not apply." },
    nas: { status: "Disk 81%", description: "Mount /srv is 81% full and rising." },
  };
  const hosts: Device["hosts"] = [
    {
      hostname: "wikilab.lab.home",
      address: "10.0.0.2",
      source: "Headquarter",
      outcome: "Failed",
      reason: "uci commit returned exit code 1",
      time: "Today, 15:42",
    },
    {
      hostname: "milestones.lab.home",
      address: "10.0.0.2",
      source: "Headquarter",
      outcome: "Applied",
      reason: "",
      time: "Today, 15:40",
    },
    {
      hostname: "nas.lab.home",
      address: "10.0.0.30",
      source: "Headquarter",
      outcome: "Applied",
      reason: "",
      time: "Dec 12",
    },
    {
      hostname: "hq.lab.home",
      address: "10.0.0.2",
      source: "Headquarter",
      outcome: "Applied",
      reason: "",
      time: "Dec 2",
    },
    {
      hostname: "printer.lab.home",
      address: "10.0.0.70",
      source: "On Device",
      outcome: "Not Managed",
      reason: "",
      time: "Nov 20",
    },
    {
      hostname: "pi-garage.lab.home",
      address: "10.0.0.21",
      source: "DHCP",
      outcome: "Not Managed",
      reason: "",
      time: "Today, 09:30",
    },
  ];
  const router: Device["router"] = {
    "Static Routes": {
      "10.40.0.0/24": "via 10.39.0.2 · wg0",
      "0.0.0.0/0": "via 192.168.1.1 · wan",
    },
    "DHCP Leases": { "pi-garage": "10.0.0.21", "kitchen-tablet": "10.0.0.61" },
    "WireGuard Peers": { C02: "10.39.0.2", NAS: "10.39.0.30" },
    Firewall: { "LAN → WAN": "Allowed", "WAN → LAN": "Blocked" },
  };
  const logConfig = Object.fromEntries(
    devices
      .filter((device) => ["c02", "nas", "pi"].includes(device.id))
      .map((device) => [device.id, config(device)])
  );
  return {
    logConfig,
    view: "sample",
    person,
    apps: [...apps],
    devices: devices.map((device) => ({
      ...device,
      notice: notices[device.id],
      ...(device.id === "gateway" ? { hosts, router } : {}),
    })),
    activity: [...activity],
    logs,
  };
}
