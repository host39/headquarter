import { type ActivityQuery, fetchAllActivity } from "@web/api/activity";
import { isAdministrator, useUser } from "@web/auth/session";
import { ActivityTable, useActivityNames } from "@web/components/Activity/ActivityTable";
import { Button } from "@web/components/Button/Button";
import { Filter, FilterBar } from "@web/components/Filter/FilterBar";
import { PageHeader } from "@web/components/Layout/PageHeader";
import { useDevices, usePeople, usePersonName } from "@web/hooks/data";
import { useChange } from "@web/hooks/useChange";
import { useQueryState } from "@web/hooks/useQueryState";
import { OUTCOME_FILTERS, OUTCOMES, tell } from "@web/lib/activity";
import { download, fileName, toCsv } from "@web/lib/download";
import { startOfDay } from "@web/lib/time";
import { type FC, useMemo } from "react";

const TIMES: [string, string][] = [
  ["1", "Today"],
  ["7", "Last 7 Days"],
  ["30", "Last 30 Days"],
];

const ActivityPage: FC = () => {
  const administrator = isAdministrator(useUser());
  const { get, set } = useQueryState();
  const devices = useDevices().data ?? [];
  const people = usePeople().data ?? [];
  const personName = usePersonName();
  const names = useActivityNames();
  const days = Number(get("when"));
  const action = OUTCOME_FILTERS[get("outcome")]?.action;
  const actorId = get("person") || undefined;
  const deviceId = get("device") || undefined;
  const query = useMemo<ActivityQuery>(
    () => ({
      action,
      actorId,
      deviceId,
      from: days ? new Date(startOfDay(Date.now(), days - 1)).toISOString() : undefined,
    }),
    [action, actorId, deviceId, days]
  );

  const save = useChange(async (_input: undefined, signal) => {
    const entries = await fetchAllActivity(query, signal);
    const rows = entries.map((entry) => {
      const { action: what, outcome, reason } = tell(entry, personName);
      const { person, device } = names(entry);
      return [entry.at, person, what, device, OUTCOMES[outcome], reason];
    });
    const heading = ["When", "Person", "Action", "Device", "Outcome", "Reason"];
    signal.throwIfAborted();
    download(fileName("activity", "csv"), "text/csv", toCsv([heading, ...rows]));
  }, []);

  return (
    <>
      <PageHeader
        title="Activity"
        note="Every change and approval, newest first"
        actions={
          <Button disabled={save.isPending} onClick={() => save.mutate(undefined)}>
            Export CSV
          </Button>
        }
      />
      <div className="mb-3 flex">
        <FilterBar>
          <Filter
            name="When"
            any="Any Time"
            value={get("when")}
            options={TIMES}
            onChange={(when) => set({ when })}
          />
          <Filter
            name="Outcome"
            any="Any"
            value={get("outcome")}
            options={Object.entries(OUTCOME_FILTERS).map(([key, { name }]) => [key, name])}
            onChange={(outcome) => set({ outcome })}
          />
          {administrator && (
            <Filter
              name="Person"
              any="Anyone"
              value={get("person")}
              options={people.map(({ id }) => [id, personName(id)])}
              onChange={(person) => set({ person })}
            />
          )}
          <Filter
            name="Device"
            any="Any"
            value={get("device")}
            options={devices.map(({ id, name }) => [id, name])}
            onChange={(device) => set({ device })}
          />
        </FilterBar>
      </div>
      <ActivityTable query={query} />
    </>
  );
};

export default ActivityPage;
