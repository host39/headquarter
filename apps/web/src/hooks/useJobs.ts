import { fetchJobs } from "@web/api/devices";

import { useFetch } from "@web/hooks/useFetch";

const EVERY = 60_000;

export function useJobs(enabled = true) {
  return useFetch(fetchJobs, { pollMs: EVERY, enabled });
}
