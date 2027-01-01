import { type ActivityQuery, fetchActivity, fetchAllActivity } from "@web/api/activity";
import { REFRESH_MS } from "@web/hooks/data";
import { useFetch } from "@web/hooks/useFetch";
import { usePages } from "@web/hooks/usePages";
import { changesOf } from "@web/lib/activity";
import { startOfDay } from "@web/lib/time";

/** The Activity log in pages, newest first. */
export function useActivity(query: ActivityQuery) {
  return usePages(
    "activity",
    query,
    (offset, signal) => fetchActivity(query, offset, signal),
    REFRESH_MS
  );
}

/** The changes sent to devices in the last seven days, each once, newest first. */
export function useWeekOfChanges() {
  const from = new Date(startOfDay(Date.now(), 6)).toISOString();
  return useFetch(
    async (signal) => changesOf(await fetchAllActivity({ action: "command", from }, signal)),
    { key: [from], topic: "activity", pollMs: REFRESH_MS }
  );
}
