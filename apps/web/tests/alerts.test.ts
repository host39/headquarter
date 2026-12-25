import type { ActivityDto, AlertDto } from "@headquarter/contracts";
import { expect, test } from "@rstest/core";
import { tell } from "@web/lib/activity";
import { progress, ruleName } from "@web/lib/alerts";

const alert = (more: Partial<AlertDto> = {}): AlertDto => ({
  id: "1",
  rule: "disk-full",
  severity: "critical",
  deviceId: "server",
  deviceName: "Server",
  summary: "Storage use of /data is 91%, above 85%",
  firedAt: "2026-12-19T10:00:00Z",
  acknowledgedAt: null,
  acknowledgedBy: null,
  resolvedAt: null,
  resolution: null,
  silenced: false,
  ...more,
});

test("an alert says who has seen it and how it ended", () => {
  const seen = { acknowledgedAt: "2026-12-19T10:05:00Z", acknowledgedBy: "jo" };
  expect(progress(alert())).toMatch(/^Since /);
  expect(progress(alert(seen))).toMatch(/ · Acknowledged By jo$/);
  const ended = { resolvedAt: "2026-12-19T12:00:00Z" };
  expect(progress(alert({ ...ended, resolution: "recovered" }))).toMatch(
    /^Recovered .* · After 2 Hours$/
  );
  expect(progress(alert({ ...ended, resolution: "unwatched" }))).toMatch(/^No Longer Watched /);
});

test("rules and silences read as words", () => {
  expect(ruleName("cpu-high")).toBe("CPU High");
  const entry = (action: string, details: ActivityDto["details"]): ActivityDto => ({
    id: action,
    at: "2026-12-19T10:00:00Z",
    actorId: "jo",
    deviceId: null,
    action,
    details,
    senderName: null,
  });
  const action = (...of: Parameters<typeof entry>) => tell(entry(...of), String).action;
  expect(action("alerts.silenced", { rule: "disk-full", minutes: 480 })).toBe(
    "Silenced Disk Full alerts for 8 Hours"
  );
  expect(action("alerts.silence-ended", { rule: null })).toBe("Ended the silence of every alert");
});
