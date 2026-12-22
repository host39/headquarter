import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { type ActivityQuery, fetchActivity, fetchAllActivity } from "@web/api/activity";
import { REFRESH_MS } from "@web/hooks/data";
import { changesOf } from "@web/lib/activity";
import { startOfDay } from "@web/lib/time";

/** The Activity log in pages, newest first. */
export function useActivity(query: ActivityQuery) {
  return useInfiniteQuery({
    queryKey: ["activity", query],
    queryFn: ({ pageParam }) => fetchActivity(query, pageParam),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const loaded = pages.reduce((sum, page) => sum + page.items.length, 0);
      return last.items.length > 0 && loaded < last.total ? loaded : undefined;
    },
    refetchInterval: REFRESH_MS,
  });
}

/** The changes sent to devices in the last seven days, each once, newest first. */
export function useWeekOfChanges() {
  const from = new Date(startOfDay(Date.now(), 6)).toISOString();
  return useQuery({
    queryKey: ["activity", "week", from],
    queryFn: () => fetchAllActivity({ action: "command", from }),
    refetchInterval: REFRESH_MS,
    select: changesOf,
  });
}
