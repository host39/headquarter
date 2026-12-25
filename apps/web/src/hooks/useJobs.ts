import { useQuery } from "@tanstack/react-query";
import { fetchJobs } from "@web/api/devices";

const EVERY = 60_000;

export function useJobs(enabled = true) {
  return useQuery({ queryKey: ["jobs"], queryFn: fetchJobs, refetchInterval: EVERY, enabled });
}
