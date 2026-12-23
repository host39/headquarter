import type { DeviceDto, DevicePlatform, TelemetryDto } from "@headquarter/contracts";
import { asText, field } from "@web/lib/fields";
import { DAY } from "@web/lib/time";

export const PLATFORMS: Record<DevicePlatform, string> = {
  linux: "Linux",
  openwrt: "OpenWrt Router",
  android: "Android",
  windows: "Windows",
  macos: "macOS",
};

/** How the Android app gets onto a phone. */
export const PHONE_GUIDE =
  "https://github.com/host39/headquarter/blob/main/apps/agent-android/README.md#enroll-a-phone";

export type DeviceKind = "server" | "pi" | "laptop" | "router" | "phone";

/** What a device is, from its platform and what it reports. */
export function kindOf(device: DeviceDto, telemetry?: TelemetryDto): DeviceKind {
  if (device.platform === "openwrt") return "router";
  if (device.platform === "android") return "phone";
  if (/raspberry/i.test(asText(field(telemetry, "device.model")?.value) ?? "")) return "pi";
  return typeof field(telemetry, "health.battery")?.value === "number" ? "laptop" : "server";
}

const LAPTOPS: Partial<Record<DevicePlatform, string>> = {
  linux: "Linux Laptop",
  windows: "Windows Laptop",
  macos: "MacBook",
};

export function kindName(device: DeviceDto, telemetry?: TelemetryDto): string {
  const kind = kindOf(device, telemetry);
  if (kind === "pi") return "Raspberry Pi";
  if (kind === "laptop") return LAPTOPS[device.platform] ?? PLATFORMS[device.platform];
  return PLATFORMS[device.platform];
}

export type DeviceStatus = "online" | "stale" | "offline" | "pending" | "rejected" | "revoked";

export const DEVICE_STATUSES: Record<DeviceStatus, string> = {
  online: "Online",
  stale: "Stale",
  offline: "Offline",
  pending: "Pending Approval",
  rejected: "Rejected",
  revoked: "Revoked",
};

/** Phones report when Android lets them, so one that was quiet for less than a day is Stale. */
export function statusOf(device: DeviceDto, now = Date.now()): DeviceStatus {
  if (device.state !== "active") return device.state;
  if (device.online) return "online";
  const quiet = now - Date.parse(device.lastSeenAt);
  return device.platform === "android" && quiet < DAY ? "stale" : "offline";
}

/** Whether the agent sends log lines from this device. */
export function hasLogs({ platform }: DeviceDto): boolean {
  return platform !== "android" && platform !== "windows";
}

/** What Headquarter asks people to look at when a mount reaches it, in percent. */
export const DISK_WARNING = 80;
