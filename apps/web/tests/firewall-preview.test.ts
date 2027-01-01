import { expect, rs, test } from "@rstest/core";
import {
  fetchRulePreview,
  PREVIEW_MAX_BYTES,
  type PreviewTarget,
  previewOutcomeSchema,
  previewRequest,
} from "@web/api/firewallPreview";

const application: PreviewTarget = {
  target: { kind: "application", id: "org.example.viewer" },
  expected_revision: "rules:42",
  expected_incarnation: null,
};

test("previews Allow and Block without destinations", () => {
  for (const mode of ["allow", "block"] as const) {
    expect(previewRequest(application, mode, "unused.example")).toEqual({
      request: { ...application, rule: { mode, sites: [] } },
    });
  }
});

test("binds a destination-dependent preview to the exact container incarnation", () => {
  const container: PreviewTarget = {
    ...application,
    target: { kind: "container", id: "target:browser" },
    expected_incarnation: "instance:17",
  };
  for (const mode of ["limit", "except"] as const) {
    expect(previewRequest(container, mode, " first.example \r\n\n second.example ")).toEqual({
      request: { ...container, rule: { mode, sites: ["first.example", "second.example"] } },
    });
  }
});

test("rejects empty site lists, control characters, UTF-8 overflow and oversized JSON", () => {
  for (const text of [
    "  ",
    "first\u0085second.example",
    "é".repeat(129),
    Array.from({ length: 192 }, () => "x".repeat(256)).join("\n"),
    "\\"
      .repeat(PREVIEW_MAX_BYTES / 2)
      .match(/.{1,256}/g)
      ?.join("\n") ?? "",
  ]) {
    expect(previewRequest(application, "limit", text)).toHaveProperty("error");
  }

  expect(previewRequest(application, "limit", "é".repeat(128))).toHaveProperty("request");
});

test("parses device conflicts and blocked outcomes with an explicit reason", () => {
  for (const state of ["stale_revision", "stale_target", "denied", "unavailable"]) {
    expect(previewOutcomeSchema.parse({ state })).toEqual({ state });
  }
  expect(
    previewOutcomeSchema.safeParse({
      state: "available",
      preview: { can_activate: false, reason: "first_packet_unverified" },
    }).success
  ).toBe(true);
  for (const preview of [
    { can_activate: false },
    { can_activate: true, reason: "container_enforcement_unavailable" },
  ]) {
    expect(previewOutcomeSchema.safeParse({ state: "available", preview }).success).toBe(false);
  }
});

test("requires a reload when the device or its management grant changes", async () => {
  const signal = new AbortController().signal;
  const request = { ...application, rule: { mode: "allow" as const, sites: [] } };
  const fetch = rs.spyOn(globalThis, "fetch");
  try {
    for (const code of ["DEVICE_STATE", "FIREWALL_GRANTS_CHANGED"]) {
      fetch.mockResolvedValueOnce(
        Response.json({ error: "Reload the device.", code }, { status: 422 })
      );
      expect(await fetchRulePreview("device", request, signal)).toEqual({ state: "denied" });
    }
  } finally {
    fetch.mockRestore();
  }
});
