// The Activity log in words: what was done, how it ended, and why.

import type { ActivityDto, CommandState } from "@headquarter/contracts";
import { ruleName } from "@web/lib/alerts";
import { fieldName } from "@web/lib/fields";
import { duration } from "@web/lib/time";
import { z } from "zod";

export type Outcome = CommandState | "done" | "policy";

export const OUTCOMES: Record<Outcome, string> = {
  done: "Done",
  applied: "Applied",
  failed: "Failed",
  refused: "Refused",
  queued: "Queued",
  sent: "Sent",
  awaitingOwner: "Waiting For Owner",
  expired: "Expired",
  noResult: "No Result",
  cancelled: "Cancelled",
  policy: "Policy Change",
};

const COMMAND_OUTCOMES: Record<string, Outcome> = {
  "command.queued": "queued",
  "command.awaiting-owner": "awaitingOwner",
  "command.approved": "queued",
  "command.declined": "cancelled",
  "command.refused": "refused",
  "command.applied": "applied",
  "command.failed": "failed",
  "command.expired": "expired",
  "command.no-result": "noResult",
  "command.cancelled": "cancelled",
};

const REASONS: Record<string, string> = {
  read_only: "The device is read only",
  "policy.device_off": "Changes are off on this device",
  "policy.owner_off": "The owner has not allowed this change",
  unsupported: "The device does not support this change",
  invalid: "The change is not valid",
  "owner.declined": "The owner declined it",
  "permission.removed": "The permission was removed",
  "sender.removed": "Its sender is no longer an administrator",
  withdrawn: "It was cancelled",
};

/** Why a change ended the way it did. The agent's own words stay as they are. */
export function reasonText(reason: string | null | undefined): string {
  return reason ? (REASONS[reason] ?? reason) : "";
}

const changeSchema = z
  .object({
    op: z.string(),
    name: z.string(),
    address: z.string(),
    target: z.string(),
    servers: z.array(z.string()),
    version: z.string(),
    gateway: z.string(),
    interface: z.string(),
  })
  .partial();

export const CAPABILITIES: Record<string, string> = {
  "agent.update": "Update Agent",
  "dns.servers": "Change DNS Servers",
  "hosts.entries": "Change Host Entries",
  "routes.static": "Change Static Routes",
  "tailnet.refresh": "Refresh Tailnet",
};

/** A change sent to a device with all it says: `Set host entry wikilab.lab.home to 10.0.0.2`. */
export function changeText(capability: string, input: unknown): string {
  const change = changeSchema.safeParse(input).data ?? {};
  const removes = change.op === "remove";
  switch (capability) {
    case "agent.update":
      return `Update agent to ${change.version}`;
    case "dns.servers":
      return change.servers?.length
        ? `Change DNS servers to ${change.servers.join(", ")}`
        : "Clear DNS servers";
    case "hosts.entries":
      return removes
        ? `Remove host entry ${change.name}`
        : `Set host entry ${change.name} to ${change.address}`;
    case "routes.static": {
      if (removes) return `Remove static route ${change.target}`;
      const on = change.interface ? ` on ${change.interface}` : "";
      return `Set static route ${change.target} via ${change.gateway}${on}`;
    }
    case "tailnet.refresh":
      return "Refresh tailnet";
    default:
      return capability;
  }
}

const detailsSchema = z
  .object({
    command: z.string(),
    capability: z.string(),
    arguments: z.json(),
    reason: z.string().nullable(),
    name: z.string(),
    pattern: z.string(),
    app: z.string(),
    rule: z.string().nullable(),
    minutes: z.number(),
    from: z.json(),
    to: z.json(),
    shared: z.union([z.array(z.string()), z.boolean()]),
    unshared: z.array(z.string()),
    enabled: z.array(z.string()),
    disabled: z.array(z.string()),
  })
  .partial();

type Details = z.infer<typeof detailsSchema>;

const SIMPLE: Record<string, string> = {
  "token.cancelled": "Cancelled enrollment token",
  "device.enrolled": "Enrolled device",
  "device.approved": "Approved device",
  "device.replaced": "Replaced device",
  "device.rejected": "Rejected device",
  "device.revoked": "Revoked device",
  "device.deleted": "Deleted device",
  "device.key-rotation-requested": "Asked the device for a new key",
  "device.key-announced": "Announced a new device key",
  "device.key-rotated": "Changed to the new device key",
  "device.key-conflict": "Device key used from two addresses",
  "device.policy-changed": "Changed the policy on the device",
  "device.logs-capped": "Removed the oldest log lines, the log store was full",
  "hub-key.rotation-started": "Started changing the hub key",
  "hub-key.rotation-completed": "Changed to the new hub key",
  "hub-key.rotation-cancelled": "Cancelled changing the hub key",
};

function sharingText({ shared, unshared, enabled, disabled }: Details): string {
  const names = (ids: string[]) => ids.map(fieldName).join(", ");
  const changes = (ids: string[]) => ids.map((id) => CAPABILITIES[id] ?? id).join(", ");
  const parts = [
    Array.isArray(shared) && shared.length > 0 && `shared ${names(shared)}`,
    unshared?.length && `stopped sharing ${names(unshared)}`,
    enabled?.length && `allowed ${changes(enabled)}`,
    disabled?.length && `turned off ${changes(disabled)}`,
  ].filter((part) => typeof part === "string");
  const text = parts.join("; ") || "changed history, logs or reporting";
  return text.charAt(0).toUpperCase() + text.slice(1);
}

const alertsOf = ({ rule }: Details) => (rule ? `${ruleName(rule)} alerts` : "every alert");

function actionText(action: string, details: Details, person: (id: unknown) => string): string {
  if (details.capability) return changeText(details.capability, details.arguments);
  switch (action) {
    case "token.created":
      return `Created enrollment token${details.name ? ` for ${details.name}` : ""}`;
    case "device.renamed":
      return `Renamed device from ${details.from}`;
    case "device.owner-changed":
      return `Changed owner to ${person(details.to)}`;
    case "device.read-only-changed":
      return details.to ? "Made the device read only" : "Allowed changes on the device";
    case "device.sharing-changed":
      return sharingText(details);
    case "device.log-path-added":
      return `Added log file ${details.pattern}`;
    case "device.log-path-removed":
      return `Removed log file ${details.pattern}`;
    case "app.access-changed":
      return `Access to ${details.app} changed from ${details.from} to ${details.to}`;
    case "alerts.silenced":
      return `Silenced ${alertsOf(details)} for ${duration((details.minutes ?? 0) * 60)}`;
    case "alerts.silence-ended":
      return `Ended the silence of ${alertsOf(details)}`;
    default:
      return SIMPLE[action] ?? action;
  }
}

const POLICY = new Set([
  "device.policy-changed",
  "device.sharing-changed",
  "device.read-only-changed",
  "app.access-changed",
]);

export type Told = { action: string; outcome: Outcome; reason: string };

/** Who sent a change, to follow its text. */
export const sentBy = (name: string | null | undefined): string =>
  name ? `, sent by ${name}` : "";

/** An entry in words. `person` answers the name of an account id. */
export function tell(
  { action, details, senderName }: ActivityDto,
  person: (id: unknown) => string
): Told {
  const known = detailsSchema.safeParse(details).data ?? {};
  return {
    action: actionText(action, known, person) + sentBy(senderName),
    outcome: COMMAND_OUTCOMES[action] ?? (POLICY.has(action) ? "policy" : "done"),
    reason: action === "command.queued" ? "Waiting for the device" : reasonText(known.reason),
  };
}

/** What the Outcome filter offers, as the actions the hub filters by. */
export const OUTCOME_FILTERS: Record<string, { name: string; action: string }> = {
  applied: { name: "Applied", action: "command.applied" },
  failed: { name: "Failed", action: "command.failed,command.no-result,command.expired" },
  refused: { name: "Refused", action: "command.refused,command.declined" },
  queued: { name: "Queued", action: "command.queued,command.awaiting-owner,command.approved" },
  changes: { name: "Any Change", action: "command" },
  devices: { name: "Devices And Tokens", action: "device,token,hub-key" },
};

/** A change sent to a device and where it is, read from the Activity log. */
export type Change = { id: string; capability: string; input: unknown; entry: ActivityDto };

/** The changes in `entries` (newest first), each once, as its newest entry tells it. */
export function changesOf(entries: ActivityDto[]): Change[] {
  const changes = new Map<string, Change>();
  for (const entry of entries) {
    const {
      command,
      capability,
      arguments: input,
    } = detailsSchema.safeParse(entry.details).data ?? {};
    if (!command || !capability || changes.has(command)) continue;
    changes.set(command, { id: command, capability, input, entry });
  }
  return [...changes.values()];
}

/** The changes that failed, unless the same one was sent again later. */
export function failedChanges(changes: Change[]): Change[] {
  const seen = new Set<string>();
  return changes.filter(({ capability, input, entry }) => {
    // The same entry or route sent again, whatever it now says, replaces the failed one.
    const { name, target } = changeSchema.safeParse(input).data ?? {};
    const subject = `${entry.deviceId} ${capability} ${name ?? target ?? ""}`;
    if (seen.has(subject)) return false;
    seen.add(subject);
    return ["failed", "noResult", "expired"].includes(COMMAND_OUTCOMES[entry.action] ?? "");
  });
}
