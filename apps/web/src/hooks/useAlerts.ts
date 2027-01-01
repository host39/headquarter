import { type AlertsQuery, fetchAlertRules, fetchAlerts, fetchSilences } from "@web/api/alerts";
import { isAdministrator, useUser } from "@web/auth/session";
import { REFRESH_MS } from "@web/hooks/data";
import { useFetch } from "@web/hooks/useFetch";
import { usePages } from "@web/hooks/usePages";

/** Open alerts, or the ones that ended, in pages with the newest first. */
export function useAlerts(query: AlertsQuery) {
  return usePages(
    "alerts",
    query,
    (offset, signal) => fetchAlerts(query, offset, signal),
    REFRESH_MS
  );
}

/** The rules in force, which only administrators may see. */
export function useAlertRules() {
  const enabled = isAdministrator(useUser());
  return useFetch(fetchAlertRules, { topic: "alerts", pollMs: REFRESH_MS, enabled });
}

export function useSilences() {
  return useFetch(fetchSilences, { topic: "alerts", pollMs: REFRESH_MS });
}
