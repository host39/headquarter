import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { type AlertsQuery, fetchAlertRules, fetchAlerts, fetchSilences } from "@web/api/alerts";
import { isAdministrator, useUser } from "@web/auth/session";
import { REFRESH_MS } from "@web/hooks/data";

/** Open alerts, or the ones that ended, in pages with the newest first. */
export function useAlerts(query: AlertsQuery) {
  return useInfiniteQuery({
    queryKey: ["alerts", query],
    queryFn: ({ pageParam }) => fetchAlerts(query, pageParam),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const loaded = pages.reduce((sum, page) => sum + page.items.length, 0);
      return last.items.length > 0 && loaded < last.total ? loaded : undefined;
    },
    refetchInterval: REFRESH_MS,
  });
}

/** The rules in force, which only administrators may see. */
export function useAlertRules() {
  const enabled = isAdministrator(useUser());
  return useQuery({
    queryKey: ["alerts", "rules"],
    queryFn: fetchAlertRules,
    refetchInterval: REFRESH_MS,
    enabled,
  });
}

export function useSilences() {
  return useQuery({
    queryKey: ["alerts", "silences"],
    queryFn: fetchSilences,
    refetchInterval: REFRESH_MS,
  });
}
