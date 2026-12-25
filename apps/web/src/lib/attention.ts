import type { DeviceDto, TelemetryDto } from "@headquarter/contracts";
import { type Change, changeText, failedChanges, sentBy } from "@web/lib/activity";
import { DISK_WARNING, statusOf } from "@web/lib/devices";
import { fullestDisk } from "@web/lib/fields";

export type Attention = { id: string; device: DeviceDto } & (
  | { what: "pending" }
  | { what: "stale" }
  | { what: "disk"; mount: string; used: number }
  | { what: "key" }
  /** Here `id` is the id of the change. */
  | { what: "failed" | "waiting"; text: string }
);

/** What to look at about a device in use, apart from the changes sent to it. */
function healthOf(device: DeviceDto, report: TelemetryDto | undefined): Attention[] {
  const items: Attention[] = [];
  if (device.details?.keyConflictAt) items.push({ id: `key ${device.id}`, device, what: "key" });
  if (statusOf(device) === "stale") items.push({ id: `stale ${device.id}`, device, what: "stale" });
  const [mount, used] = fullestDisk(report) ?? ["", 0];
  if (used >= DISK_WARNING)
    items.push({ id: `disk ${device.id}`, device, what: "disk", mount, used });
  return items;
}

/** What someone has to look at, the most pressing first. `changes` are newest first. */
export function attentionOf(
  devices: DeviceDto[],
  reports: Map<string, TelemetryDto>,
  changes: Change[],
  userId: string
): Attention[] {
  const about = (some: Change[], what: "waiting" | "failed") =>
    some.flatMap(({ id, capability, input, entry }): Attention[] => {
      const device = devices.find((one) => one.id === entry.deviceId);
      return device
        ? [{ id, device, what, text: changeText(capability, input) + sentBy(entry.senderName) }]
        : [];
    });
  const waiting = changes.filter(({ entry }) => entry.action === "command.awaiting-owner");
  return [
    ...devices
      .filter(({ state }) => state === "pending")
      .map((device): Attention => ({ id: `pending ${device.id}`, device, what: "pending" })),
    // Only the owner can answer.
    ...about(waiting, "waiting").filter(({ device }) => device.ownerId === userId),
    ...about(failedChanges(changes), "failed"),
    ...devices
      .filter(({ state }) => state === "active")
      .flatMap((device) => healthOf(device, reports.get(device.id))),
  ];
}
