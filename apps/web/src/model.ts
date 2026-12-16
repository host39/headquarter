import { z } from "zod";

export const levels = ["Public", "Signed-In Users", "Managers", "Administrators"] as const;
export type Access = (typeof levels)[number];
export const publicApp = z.object({
  id: z.string().regex(/^[a-z0-9-]{1,80}$/i),
  name: z.string().trim().min(1).max(100),
  address: z
    .string()
    .max(2000)
    .regex(/^https?:\/\/[^/\s\\]+/i)
    .refine((value) => {
      if (!URL.canParse(value) || /[\\\s]/.test(value)) return false;
      const url = new URL(value);
      return !url.username && !url.password && Boolean(url.hostname);
    }),
  icon: z
    .string()
    .max(135000)
    .regex(/^(?:[a-z0-9-]*|data:image\/(?:png|svg\+xml);base64,[a-zA-Z0-9+/=]+)$/i),
  status: z.enum(["Up", "Down", "Degraded"]).nullable(),
  newTab: z.boolean(),
});
export const appSchema = publicApp.extend({
  access: z.enum(levels),
  pinned: z.boolean(),
  health: z
    .string()
    .max(256)
    .regex(/^(?:\/(?!\/)[^\s\\]*)?$/),
  logs: z
    .object({
      source: z.enum(["Docker Container", "Podman Container", "Systemd Unit", "Log File"]),
      device: z.string().min(1).max(80),
      target: z.string().trim().min(1).max(256),
      days: z.number().int().nonnegative(),
    })
    .nullable(),
});
export type PublicApp = z.infer<typeof publicApp>;
export type App = z.infer<typeof appSchema>;
const metric = z.union([
  z.number().min(0).max(100),
  z.enum(["Unavailable", "Opted Out", "Stale", "None"]),
]);
export type Metric = z.infer<typeof metric>;
export const kinds = [
  "Linux Server",
  "Raspberry Pi",
  "OpenWrt Router",
  "Android Phone",
  "Android Tablet",
  "Linux Desktop",
] as const;
const hostSchema = z.object({
  hostname: z.string(),
  address: z.ipv4(),
  source: z.string(),
  outcome: z.enum(["Applied", "Failed", "Queued", "Refused", "Not Managed"]),
  reason: z.string(),
  time: z.string(),
});
export type HostEntry = z.infer<typeof hostSchema>;
const deviceSchema = z.object({
  id: z.string(),
  name: z.string(),
  kind: z.enum(kinds),
  owner: z.string(),
  status: z.enum(["Online", "Offline", "Stale", "Pending Approval", "Awaiting Report"]),
  seen: z.string(),
  version: z.string(),
  system: z.string(),
  hosts: z.array(hostSchema),
  router: z.record(z.string(), z.record(z.string(), z.string())),
  notice: z.object({ status: z.string(), description: z.string() }).optional(),
  writable: z.boolean(),
  network: z.array(z.object({ address: z.ipv4(), kind: z.string(), port: z.string() })),
  dns: z.string(),
  cpu: metric,
  memory: metric,
  disk: metric,
  battery: metric,
  history: z.record(z.string(), z.array(z.number())),
  mounts: z.array(
    z.object({ mount: z.string(), device: z.string(), used: z.number(), space: z.string() })
  ),
  health: z.record(z.string(), z.string()),
  versions: z.record(z.string(), z.string()),
  containers: z.array(
    z.object({ name: z.string(), image: z.string(), state: z.string(), restarts: z.number() })
  ),
});
export type Device = z.infer<typeof deviceSchema>;
const eventSchema = z.object({
  time: z.string(),
  person: z.string(),
  action: z.string(),
  device: z.string(),
  outcome: z.enum(["Applied", "Refused", "Queued", "Failed", "Done", "Policy Change"]),
  reason: z.string(),
});
export type EventRecord = z.infer<typeof eventSchema>;
export const logSchema = z.object({
  device: z.string(),
  source: z.string(),
  origin: z.string(),
  level: z.enum(["Info", "Warning", "Error"]),
  message: z.string(),
  time: z.number(),
});
export type LogLine = z.infer<typeof logSchema>;
const logConfig = z.object({
  stored: z.string(),
  sources: z.array(
    z.object({
      name: z.string(),
      description: z.string(),
      enabled: z.boolean(),
      days: z.number(),
      minimum: z.string(),
    })
  ),
});
export type LogConfig = z.infer<typeof logConfig>;
export const workspace = z.object({
  view: z.literal("sample"),
  person: z.string(),
  devices: z.array(deviceSchema),
  apps: z.array(appSchema),
  activity: z.array(eventSchema),
  logs: z.array(logSchema),
  logConfig: z.record(z.string(), logConfig),
});
export type Workspace = z.infer<typeof workspace>;
export const snapshot = z.discriminatedUnion("view", [
  workspace,
  z.object({ view: z.literal("public"), apps: z.array(publicApp) }),
]);
export type Snapshot = z.infer<typeof snapshot>;
