import type { CommandDto, LogLineDto, TelemetryDto } from "@headquarter/contracts";
import { describe, expect, test } from "@rstest/core";
import { ceiling, toLines, toPath } from "@web/lib/chart";
import { toCsv } from "@web/lib/download";
import { addresses, missing, valueText } from "@web/lib/fields";
import { keyed, linesAround } from "@web/lib/logs";
import { enrollLink, phoneCode, thisPhoneLink } from "@web/lib/phone";
import { managedEntries } from "@web/lib/router";
import { ago, duration, when } from "@web/lib/time";

describe("chart", () => {
  const point = (minute: number, average: number) => ({
    time: new Date(minute * 60_000).toISOString(),
    minimum: average,
    average,
    maximum: average,
  });

  test("starts a new line after a time without reports", () => {
    const points = [0, 1, 2, 30, 31].map((minute) => point(minute, 50));
    const lines = toLines(points, 0, 60 * 60_000, 100);
    expect(lines.map((line) => line.length)).toEqual([3, 2]);
    expect(toPath(lines.slice(1), 60, 10)).toBe("M30.0,5.0L31.0,5.0");
  });

  test("ends an axis at a round number", () => {
    expect([0.4, 3, 100, 130].map(ceiling)).toEqual([1, 5, 100, 200]);
  });
});

describe("time", () => {
  const now = new Date(2026, 11, 19, 15, 0).getTime();
  const at = (day: number, hour: number, minute = 0) =>
    new Date(2026, 11, day, hour, minute).getTime();

  test("names recent times", () => {
    expect(ago(now - 30_000, now)).toBe("Now");
    expect(ago(at(19, 14, 57), now)).toBe("3 min ago");
    expect(ago(at(19, 14), now)).toBe("1 hour ago");
    expect(ago(at(18, 23), now)).toBe("Yesterday, 23:00");
    expect(when(at(16, 8), now)).toBe("Wed, 08:00");
    expect(when(at(2, 8), now)).toBe("Dec 2");
    expect(when(new Date(2025, 11, 2).getTime(), now)).toBe("Dec 2, 2025");
  });

  test("tells a duration in its largest unit", () => {
    expect([20, 7_200, 3_542_400].map(duration)).toEqual(["1 Minute", "2 Hours", "41 Days"]);
  });
});

test("CSV cells are quoted, and never read as formulas", () => {
  expect(
    toCsv([
      ["a", 'say "hi", twice'],
      ["=1+1", "-"],
      ["x;=1+1;", "y\t@z"],
    ])
  ).toBe(`a,"say ""hi"", twice"\r\n'=1+1,'-\r\nx;'=1+1;,y\t'@z\r\n`);
});

describe("fields", () => {
  const telemetry = {
    fields: [
      {
        id: "net.addresses",
        status: "shared",
        value: [
          { interface: "docker0", address: "172.17.0.1/16", kind: "local" },
          { interface: "eth0", address: "fe80::1/64", kind: "local" },
          { interface: "eth0", address: "10.0.0.30/24", kind: "local" },
          { interface: "wg0", address: "10.39.0.30/24", kind: "wireguard" },
        ],
      },
    ],
  } as unknown as TelemetryDto;

  test("picks the addresses people type", () => {
    expect(addresses(telemetry)).toEqual(["10.0.0.30", "10.39.0.30"]);
    expect(addresses(undefined)).toEqual([undefined, undefined]);
  });

  test("says why a value is missing", () => {
    const field = (id: string, status: string) =>
      missing({ id, status, value: null } as unknown as TelemetryDto["fields"][number]);
    expect(field("health.cpu", "deviceOff")).toBe("Off On Device");
    expect(field("health.cpu", "ownerOff")).toBe("Opted Out");
    expect(field("health.battery", "unavailable")).toBe("None");
  });

  test("reads values on one line", () => {
    expect(valueText("health.memory", 48.4)).toBe("48%");
    expect(valueText("health.load", 0.4)).toBe("0.40");
    expect(valueText("device.lock", "Secured")).toBe("Screen Lock On");
    expect(
      valueText("health.smart", [{ disk: "sda", health: "Passed", problem: "Worn out" }])
    ).toBe("sda Worn out");
    expect(
      valueText("services.list", [
        { name: "backup", state: "failed", restarts: "0" },
        { name: "web", state: "active", restarts: "3" },
      ])
    ).toBe("backup failed, web restarted, 3 in total");
    expect(
      valueText("services.list", [
        { name: "web", state: "failed", restarts: "0", manager: "user:1001" },
        { manager: "user:1001", state: "observed" },
        { manager: "user:1002", state: "unavailable" },
      ])
    ).toBe("web (user UID 1001) failed, Service status unavailable for user UID 1002");
    expect(valueText("services.list", [{ manager: "user:1001", state: "observed" }])).toBe("None");
    expect(valueText("services.list", [])).toBe("None");
  });
});

test("only a plain address goes into the commands people paste", () => {
  const report = (...rows: string[]) =>
    ({
      fields: [
        {
          id: "net.addresses",
          status: "shared",
          value: rows.map((address) => ({ interface: "lan", address, kind: "local" })),
        },
      ],
    }) as unknown as TelemetryDto;
  expect(addresses(report("10.0.0.2;reboot/24"))).toEqual([undefined, undefined]);
  expect(addresses(report("-oProxyCommand=reboot", "10.0.0.2/24"))[0]).toBe("10.0.0.2");
  expect(addresses(report("fd00::2/64"))[0]).toBe("fd00::2");
});

test("log lines that repeat keep their own keys, and link to their surroundings", () => {
  const line = {
    time: "2026-12-19T10:00:00Z",
    deviceId: "nas",
    name: "sshd",
    message: "same",
  } as LogLineDto;
  const keys = keyed([line, line]).map(({ key }) => key);
  expect(new Set(keys).size).toBe(2);
  expect(new URLSearchParams(linesAround(line).split("?")[1]).get("from")).toBe(
    "2026-12-19T09:59:00.000Z"
  );
});

test("router entries show the newest change, and first those that did not arrive", () => {
  const change = (id: string, state: string, name: string, op = "put") =>
    ({
      id,
      state,
      capability: "hosts.entries",
      arguments: { op, name, address: "10.0.0.2" },
    }) as unknown as CommandDto;
  const entries = managedEntries(
    [
      { name: "nas.lab.home", address: "10.0.0.30" },
      { name: "wiki.lab.home", address: "10.0.0.2" },
    ],
    [
      change("4", "failed", "photos.lab.home"),
      change("3", "applied", "wiki.lab.home"),
      change("2", "failed", "wiki.lab.home"),
      change("1", "applied", "gone.lab.home"),
    ],
    "hosts.entries",
    "name"
  );
  expect(entries.map(({ key, present, change: { id } = {} }) => [key, present, id])).toEqual([
    ["photos.lab.home", false, "4"],
    ["nas.lab.home", true, undefined],
    ["wiki.lab.home", true, "3"],
  ]);
});

describe("phone", () => {
  test("carries the token to the app outside of any request", () => {
    const code = new URL(phoneCode("https://hq.lab.home:8443", "hq1.id.secret.pin"));
    expect([code.pathname, code.search, code.hash]).toEqual([
      "/enroll-phone",
      "",
      "#hq1.id.secret.pin",
    ]);
    const link = new URL(enrollLink("https://hq.lab.home:8443", "hq1.id.secret.pin"));
    expect(link.protocol + link.host).toBe("headquarter:enroll");
    expect(Object.fromEntries(link.searchParams)).toEqual({
      hub: "hq.lab.home",
      portal: "https://hq.lab.home:8443",
      token: "hq1.id.secret.pin",
    });
  });

  test("tells the app the places of its bar", () => {
    const link = new URL(thisPhoneLink(["/devices", "/apps"]));
    expect(link.searchParams.get("places")).toBe("/devices,/apps");
  });
});
