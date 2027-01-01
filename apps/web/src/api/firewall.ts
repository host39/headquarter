import {
  detailsResponseSchema,
  firewallPolicySchema,
  firewallStatusSchema,
} from "@headquarter/contracts";
import { apiFetch, send, withQuery } from "@web/api/client";

const status = detailsResponseSchema(firewallStatusSchema);
const policy = detailsResponseSchema(firewallPolicySchema);

function readOptions(id: string, operation: "status" | "policy", refresh: boolean) {
  return withQuery(`/api/v1/devices/${encodeURIComponent(id)}/firewall/${operation}`, {
    refresh: refresh || undefined,
  });
}

export async function fetchFirewallStatus(id: string, refresh: boolean, signal: AbortSignal) {
  return (
    await apiFetch(readOptions(id, "status", refresh), status, {
      method: "POST",
      cache: "no-store",
      signal,
    })
  ).data;
}

export async function fetchFirewallPolicy(id: string, refresh: boolean, signal: AbortSignal) {
  const response = await send(readOptions(id, "policy", refresh), {
    method: "POST",
    cache: "no-store",
    signal,
  });
  // Revisions and workload identities must round-trip exactly when previewing a rule.
  return policy.parse(await response.json()).data;
}
