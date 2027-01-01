import { detailsResponseSchema } from "@headquarter/contracts";
import { ApiError, send } from "@web/api/client";
import { reveal } from "@web/lib/reveal";
import { z } from "zod";

export const FIREWALL_ACTIVITY_SEARCH_BYTES = 256;
const MAX_ROWS = 256;

const record = {
  id: z.string().min(1),
  first: z.int().nonnegative(),
  last: z.int().nonnegative().max(8_640_000_000_000),
  count: z.int().positive(),
};
const visibleText = (value: string) => String(reveal(value));
const traffic = {
  target: z.strictObject({
    kind: z.enum(["application", "container"]),
    id: z.string().min(1).transform(visibleText),
  }),
  incarnation: z.string().transform(visibleText).optional(),
};

// Reject a row that carries destination data even if it is otherwise a valid Activity event.
const eventSchema = z.discriminatedUnion("kind", [
  z.strictObject({ ...record, ...traffic, kind: z.literal("allowed") }),
  z.strictObject({
    ...record,
    ...traffic,
    kind: z.literal("blocked"),
    reason: z.enum(["app", "network", "sites", "except"]),
  }),
  z.strictObject({
    ...record,
    kind: z.literal("change"),
    change: z.enum(["network", "vpn_up", "vpn_down", "rules", "firewall_on", "firewall_off"]),
  }),
]);

// The receipt encodes a 16-byte Secret as unpadded base64url.
export const firewallActivityResponseSchema = z.strictObject({
  receipt: z
    .string()
    .length(22)
    .regex(/^[A-Za-z0-9_-]{21}[AQgw]$/)
    .nullable(),
  result: z.discriminatedUnion("state", [
    z.strictObject({
      state: z.literal("page"),
      activity: z.strictObject({
        generation: z.string().min(1),
        entries: z.array(eventSchema).max(MAX_ROWS),
        recovered: z.boolean().optional(),
        has_older: z.boolean(),
        can_read_changes: z.boolean(),
      }),
    }),
    z.strictObject({
      state: z.literal("changes"),
      activity: z.strictObject({
        generation: z.string().min(1),
        upserts: z.array(eventSchema).max(MAX_ROWS),
        deleted: z.array(z.string().min(1)).max(MAX_ROWS),
        has_more: z.boolean(),
      }),
    }),
    z.strictObject({
      state: z.enum([
        "unchanged",
        "closed",
        "cursor_reset",
        "denied",
        "unsupported",
        "unavailable",
        "stopped",
        "incompatible",
        "oversized",
        "offline",
        "unsupported_agent",
      ]),
    }),
  ]),
});

export type FirewallActivityEvent = z.infer<typeof eventSchema>;
export type FirewallActivityKind = FirewallActivityEvent["kind"];
export type FirewallActivityResponse = z.infer<typeof firewallActivityResponseSchema>;

type StartQuery = {
  op: "start";
  filter?: { kind?: FirewallActivityKind; search?: string };
  limit: number;
};
type FollowUpQuery =
  { op: "older_page"; limit: number } | { op: "incremental"; limit: number } | { op: "close" };

export type FirewallActivityQuery = StartQuery | FollowUpQuery;
export type FirewallActivityRequest =
  { query: StartQuery; receipt?: never } | { query: FollowUpQuery; receipt: string };

const responseSchema = detailsResponseSchema(firewallActivityResponseSchema);

export async function fetchFirewallActivity(
  id: string,
  request: FirewallActivityRequest,
  signal?: AbortSignal
): Promise<FirewallActivityResponse> {
  const { query } = request;
  const json =
    query.op === "start"
      ? {
          query: {
            op: query.op,
            projection: "redacted",
            filter: { kind: query.filter?.kind, search: query.filter?.search },
            limit: query.limit,
          },
        }
      : {
          receipt: request.receipt,
          query: query.op === "close" ? { op: query.op } : { op: query.op, limit: query.limit },
        };
  const response = await send(`/api/v1/devices/${encodeURIComponent(id)}/firewall/activity`, {
    method: "POST",
    json,
    cache: "no-store",
    signal,
  });
  const body: unknown = await response.json().catch((error: unknown) => {
    if (error instanceof SyntaxError) return undefined;
    throw error;
  });
  const decoded = responseSchema.safeParse(body);
  if (!decoded.success) {
    throw new ApiError(
      "The server returned an invalid firewall activity response.",
      response.status
    );
  }
  return decoded.data.data;
}
