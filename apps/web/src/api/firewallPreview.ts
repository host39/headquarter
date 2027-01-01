import { detailsResponseSchema, type FirewallPolicyDto } from "@headquarter/contracts";
import { ApiError, apiFetch } from "@web/api/client";
import { z } from "zod";

export const RULE_MODES = ["allow", "block", "limit", "except"] as const;
export type RuleMode = (typeof RULE_MODES)[number];

export type PreviewTarget = {
  target: { kind: "application" | "container"; id: string };
  expected_revision: string;
  expected_incarnation: string | null;
};

type Policy = Extract<FirewallPolicyDto, { state: "available" }>["policy"];
type Workload = Policy["workloads"][number];

export function previewTarget(
  revision: string,
  target: PreviewTarget["target"],
  workload: Workload | undefined
): PreviewTarget | undefined {
  if (!revision) return undefined;
  if (target.kind === "application") {
    return { target, expected_revision: revision, expected_incarnation: null };
  }
  // An unbound or offline workload has no current enforceable identity for a preview.
  if (
    workload?.target.kind === "container" &&
    workload.target.id === target.id &&
    workload.reason === "firstPacketUnverified" &&
    workload.coverage === "unsupported" &&
    workload.runtime &&
    workload.instance &&
    workload.ownerUid !== null &&
    workload.incarnation
  ) {
    return { target, expected_revision: revision, expected_incarnation: workload.incarnation };
  }
}

type PreviewRequest = PreviewTarget & { rule: { mode: RuleMode; sites: string[] } };

// The wire limit in firewall_management.rs covers the complete JSON request.
export const PREVIEW_MAX_BYTES = 48 * 1024;
const SITE_MAX_BYTES = 256;
const bytes = new TextEncoder();
const controls = /\p{Cc}/u;

export function needsSites(mode: RuleMode) {
  return mode === "limit" || mode === "except";
}

export function previewRequest(target: PreviewTarget, mode: RuleMode, text: string) {
  const sites = needsSites(mode)
    ? text
        .split("\n")
        .map((site) => site.trim())
        .filter(Boolean)
    : [];
  const request: PreviewRequest = { ...target, rule: { mode, sites } };
  if (needsSites(mode) && sites.length === 0) return { error: "Enter at least one site." };
  if (sites.some((site) => bytes.encode(site).length > SITE_MAX_BYTES || controls.test(site))) {
    return { error: "Use up to 256 bytes per site and remove control characters." };
  }
  if (bytes.encode(JSON.stringify(request)).length > PREVIEW_MAX_BYTES) {
    return { error: "Shorten the site list and try again." };
  }
  return { request };
}

const result = z.discriminatedUnion("can_activate", [
  z.strictObject({ can_activate: z.literal(true) }),
  z.strictObject({
    can_activate: z.literal(false),
    reason: z.enum(["first_packet_unverified", "container_enforcement_unavailable"]),
  }),
]);

export const previewOutcomeSchema = z.discriminatedUnion("state", [
  z.strictObject({ state: z.literal("available"), preview: result }),
  z.strictObject({
    state: z.enum([
      "invalid",
      "stale_revision",
      "stale_target",
      "denied",
      "stopped",
      "incompatible",
      "unsupported",
      "unavailable",
    ]),
  }),
]);

export type PreviewOutcome = z.infer<typeof previewOutcomeSchema>;

const response = detailsResponseSchema(previewOutcomeSchema);

export async function fetchRulePreview(
  id: string,
  request: PreviewRequest,
  signal: AbortSignal
): Promise<PreviewOutcome> {
  const path = `/api/v1/devices/${encodeURIComponent(id)}/firewall/policy/preview`;
  try {
    return (
      await apiFetch(path, response, { method: "POST", json: request, cache: "no-store", signal })
    ).data;
  } catch (error) {
    if (!(error instanceof ApiError)) return { state: "unavailable" };
    if ([401, 403, 404].includes(error.status)) return { state: "denied" };
    if (
      error.status === 422 &&
      (error.code === "DEVICE_STATE" || error.code === "FIREWALL_GRANTS_CHANGED")
    ) {
      return { state: "denied" };
    }
    if ([400, 413].includes(error.status)) return { state: "invalid" };
    return { state: "unavailable" };
  }
}
