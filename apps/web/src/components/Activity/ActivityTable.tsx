import type { ActivityDto } from "@headquarter/contracts";
import type { ActivityQuery } from "@web/api/activity";
import { OutcomePill } from "@web/components/Activity/OutcomePill";
import { Button } from "@web/components/Button/Button";
import { Loaded } from "@web/components/Suspense/Loaded";
import { DataTable } from "@web/components/Table/DataTable";
import { useDevices, usePersonName } from "@web/hooks/data";
import { useActivity } from "@web/hooks/useActivity";
import { tell } from "@web/lib/activity";
import { when } from "@web/lib/time";
import { type FC, useCallback } from "react";

/** Who did it and where, for an entry. */
export function useActivityNames() {
  const active = useDevices().data;
  const archived = useDevices(true).data;
  const personName = usePersonName();
  return useCallback(
    ({ actorId, deviceId }: ActivityDto) => {
      const device = [...(active ?? []), ...(archived ?? [])].find(({ id }) => id === deviceId);
      const fallback = deviceId ? "Deleted Device" : "Headquarter";
      const nobody = deviceId ? "Device" : "Headquarter";
      return {
        person: actorId ? personName(actorId) : nobody,
        device: device?.name ?? fallback,
      };
    },
    [active, archived, personName]
  );
}

/** The Activity log; `device` leaves out the column of the device it is about. */
export const ActivityTable: FC<{ query: ActivityQuery; device?: boolean }> = ({
  query,
  device,
}) => {
  const activity = useActivity(query);
  const names = useActivityNames();
  const personName = usePersonName();
  const rows = activity.data?.pages.flatMap(({ items }) => items) ?? [];
  const told = (entry: ActivityDto) => tell(entry, personName);
  return (
    <section className="card overflow-hidden">
      <Loaded of={activity} empty={rows.length === 0 && "No Activity Yet"}>
        <DataTable
          rows={rows}
          rowKey={({ id }) => id}
          columns={[
            {
              label: "When",
              className: "whitespace-nowrap text-muted",
              cell: ({ at }) => <time dateTime={at}>{when(at)}</time>,
            },
            { label: "Person", cell: (entry) => names(entry).person },
            { label: "Action", cell: (entry) => told(entry).action },
            ...(device
              ? []
              : [{ label: "Device", cell: (entry: ActivityDto) => names(entry).device }]),
            { label: "Outcome", cell: (entry) => <OutcomePill outcome={told(entry).outcome} /> },
            { label: "Reason", className: "text-muted", cell: (entry) => told(entry).reason },
          ]}
          card={(entry) => {
            const { action, outcome, reason } = told(entry);
            const { person, device: where } = names(entry);
            return (
              <div className="flex items-start gap-3">
                <div className="min-w-0 flex-1">
                  <p className="font-medium break-words">{action}</p>
                  <p className="text-[13px] text-muted">
                    {[when(entry.at), person, !device && where].filter(Boolean).join(" · ")}
                  </p>
                  {reason && <p className="text-[13px] break-words text-muted">{reason}</p>}
                </div>
                <OutcomePill outcome={outcome} />
              </div>
            );
          }}
        />
        {activity.hasNextPage && (
          <div className="border-t border-divider p-3 text-center">
            <Button
              small
              disabled={activity.isFetchingNextPage}
              onClick={() => void activity.fetchNextPage()}
            >
              Show More
            </Button>
          </div>
        )}
      </Loaded>
    </section>
  );
};
