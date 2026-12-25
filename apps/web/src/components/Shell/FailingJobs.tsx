import { useJobs } from "@web/hooks/useJobs";
import { FAILING, jobName } from "@web/lib/jobs";
import path from "@web/routes/path";
import type { FC } from "react";
import { Link } from "react-router-dom";

/** Warns an administrator on every screen about upkeep that keeps failing. */
export const FailingJobs: FC<{ administrator: boolean }> = ({ administrator }) => {
  const jobs = useJobs(administrator);
  const failing = jobs.data?.filter(({ failures }) => failures >= FAILING) ?? [];
  if (failing.length === 0) return null;
  return (
    <p role="alert" className="mb-4 rounded-lg border border-line bg-surface px-4 py-3">
      The hub keeps failing at {failing.map(({ job }) => jobName(job)).join(", ")}.{" "}
      <Link to={`${path.settings}/upkeep`} className="font-medium text-accent">
        See Upkeep
      </Link>
    </p>
  );
};
