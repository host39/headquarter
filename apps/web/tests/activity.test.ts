import type { ActivityDto, DeviceDto, TelemetryDto } from "@headquarter/contracts";
import { describe, expect, test } from "@rstest/core";
import { changesOf, failedChanges, tell } from "@web/lib/activity";
import { attentionOf } from "@web/lib/attention";

const entry = (action: string, details: ActivityDto["details"] = {}, id = action): ActivityDto => ({
  id,
  at: "2026-12-19T10:00:00Z",
  actorId: null,
  deviceId: "gateway",
  action,
  details,
});

const host = (command: string, state: string, name = "wiki.lab.home") =>
  entry(
    `command.${state}`,
    { command, capability: "hosts.entries", arguments: { op: "put", name, address: "10.0.0.2" } },
    `${command} ${state}`
  );

const device = (id: string, more: Partial<DeviceDto> = {}): DeviceDto => ({
  id,
  name: id,
  platform: "linux",
  state: "active",
  ownerId: "jo",
  readOnly: false,
  replaces: null,
  createdAt: "2026-12-01T10:00:00Z",
  updatedAt: "2026-12-01T10:00:00Z",
  lastSeenAt: "2026-12-19T10:00:00Z",
  online: true,
  approvedAt: null,
  archivedAt: null,
  details: null,
  ...more,
});

describe("tell", () => {
  const person = (id: unknown) => (id === "sam" ? "Sam Doe" : "Someone");

  test("names what was done, how it ended and why", () => {
    expect(tell(host("1", "queued"), person)).toEqual({
      action: "Add host entry wiki.lab.home",
      outcome: "queued",
      reason: "Waiting for the device",
    });
    const refused = entry("command.refused", {
      capability: "dns.servers",
      arguments: { servers: ["10.0.0.1", "9.9.9.9"] },
      reason: "read_only",
    });
    expect(tell(refused, person)).toEqual({
      action: "Change DNS servers to 10.0.0.1, 9.9.9.9",
      outcome: "refused",
      reason: "The device is read only",
    });
  });

  test("tells sharing and owner changes in names", () => {
    const sharing = entry("device.sharing-changed", {
      shared: ["health.cpu"],
      unshared: ["health.battery"],
      disabled: ["dns.servers"],
    });
    expect(tell(sharing, person)).toMatchObject({
      action: "Shared CPU; stopped sharing Battery; turned off Change DNS Servers",
      outcome: "policy",
    });
    expect(tell(entry("device.owner-changed", { to: "sam" }), person).action).toBe(
      "Changed owner to Sam Doe"
    );
  });

  test("keeps an action it does not know", () => {
    expect(tell(entry("device.moved", "text"), person)).toEqual({
      action: "device.moved",
      outcome: "done",
      reason: "",
    });
  });
});

describe("changes", () => {
  test("shows each change once, as its newest entry tells it", () => {
    const changes = changesOf([host("1", "failed"), entry("device.approved"), host("1", "queued")]);
    expect(changes.map(({ id, entry: { action } }) => [id, action])).toEqual([
      ["1", "command.failed"],
    ]);
  });

  test("forgets a failure once the same change was sent again", () => {
    const failed = changesOf([
      host("3", "applied"),
      host("2", "failed", "nas.lab.home"),
      host("1", "failed"),
    ]);
    expect(failedChanges(failed).map(({ id }) => id)).toEqual(["2"]);
  });
});

test("needs attention: approvals, answers, failures, then health", () => {
  const report = {
    fields: [{ id: "health.disk", status: "shared", value: { "/": 44, "/srv": 81 } }],
  } as unknown as TelemetryDto;
  const devices = [
    device("gateway", { platform: "openwrt" }),
    device("nas"),
    device("new", { state: "pending" }),
  ];
  const changes = changesOf([host("2", "awaiting-owner"), host("1", "failed", "nas.lab.home")]);
  const items = (user: string) =>
    attentionOf(devices, new Map([["nas", report]]), changes, user).map(
      ({ what, device: { id } }) => `${what} ${id}`
    );
  expect(items("jo")).toEqual(["pending new", "waiting gateway", "failed gateway", "disk nas"]);
  expect(items("sam")).toEqual(["pending new", "failed gateway", "disk nas"]);
});
