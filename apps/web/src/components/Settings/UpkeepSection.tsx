import { Card } from "@web/components/Card/Card";
import { Pill } from "@web/components/Pill";
import { Loaded } from "@web/components/Suspense/Loaded";
import { useJobs } from "@web/hooks/useJobs";
import { jobName } from "@web/lib/jobs";
import { count } from "@web/lib/text";
import { when } from "@web/lib/time";
import type { FC } from "react";

/** The hub's own jobs, and when each last succeeded since the server started. */
export const UpkeepSection: FC = () => {
  const jobs = useJobs();
  return (
    <Card title="Upkeep" className="max-w-2xl">
      <Loaded of={jobs} empty={jobs.data?.length === 0 && "No Job Has Run Yet"}>
        <ul className="px-4">
          {jobs.data?.map(({ job, lastSucceededAt, failures }) => (
            <li key={job} className="list-row">
              <span className="min-w-0 flex-1">
                <span className="block font-medium">{jobName(job)}</span>
                <span className="block text-[13px] text-muted">
                  {lastSucceededAt ? `Succeeded ${when(lastSucceededAt)}` : "Has Not Succeeded"}
                </span>
              </span>
              {failures > 0 && <Pill>{count(failures, "Failure")}</Pill>}
            </li>
          ))}
        </ul>
      </Loaded>
    </Card>
  );
};
