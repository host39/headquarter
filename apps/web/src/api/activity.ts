import { type ActivityDto, activitySchema, listResponseSchema } from "@headquarter/contracts";
import { apiFetch, withQuery } from "@web/api/client";

export const ACTIVITY_PAGE = 100;

const activity = listResponseSchema(activitySchema);

export type ActivityQuery = {
  deviceId?: string;
  actorId?: string;
  /** Action ids or areas such as `command`, with commas. */
  action?: string;
  from?: string;
};

export function fetchActivity(query: ActivityQuery, offset = 0, signal?: AbortSignal) {
  const path = withQuery("/api/v1/activity", { ...query, limit: ACTIVITY_PAGE, offset });
  return apiFetch(path, activity, { signal });
}

/** Every entry of the query, for the export. */
export async function fetchAllActivity(
  query: ActivityQuery,
  signal?: AbortSignal
): Promise<ActivityDto[]> {
  const items: ActivityDto[] = [];
  while (true) {
    const page = await fetchActivity(query, items.length, signal);
    items.push(...page.items);
    if (page.items.length === 0 || items.length >= page.total) return items;
  }
}
