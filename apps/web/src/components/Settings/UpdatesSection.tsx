import type { DeviceDto, ReleaseDto } from "@headquarter/contracts";
import { Button } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { useSendChange } from "@web/components/Device/ChangeDialog";
import { DeviceIcon } from "@web/components/Device/DeviceIcon";
import { Confirm } from "@web/components/Dialog/Confirm";
import { Pill } from "@web/components/Pill";
import { Loaded } from "@web/components/Suspense/Loaded";
import { DataTable } from "@web/components/Table/DataTable";
import { useDevices, useReleases } from "@web/hooks/data";
import { count } from "@web/lib/text";
import { when } from "@web/lib/time";
import { type FC, useState } from "react";

/** The most devices one change goes to. */
const AT_ONCE = 50;

const files = ({ artifacts }: ReleaseDto) => {
  const held = artifacts.filter(({ mirrored }) => mirrored).length;
  return `${held} of ${count(artifacts.length, "file")} on the hub`;
};

export const UpdatesSection: FC = () => {
  const releases = useReleases();
  const query = useDevices();
  const devices = query.data ?? [];
  const send = useSendChange();
  const [asking, setAsking] = useState<DeviceDto[]>();
  const latest = releases.data?.find((release) => release.latest)?.version;
  const active = devices.filter(({ state }) => state === "active");
  const all = active.filter(({ details }) => details?.needsUpdate);
  const behind = all.slice(0, AT_ONCE);
  const noRelease = active.some(({ details }) => details?.needsUpdate === null);
  return (
    <>
      <Card
        title="Devices To Update"
        note={query.data && !noRelease ? all.length : undefined}
        actions={
          behind.length > 1 && (
            <Button small variant="primary" onClick={() => setAsking(behind)}>
              Update All
            </Button>
          )
        }
      >
        <Loaded
          of={query}
          empty={
            behind.length === 0 &&
            (noRelease ? "Unknown Until A Release Is On This Hub" : "Every Agent Is Up To Date")
          }
        >
          <ul className="px-4">
            {behind.map((device) => (
              <li key={device.id} className="list-row">
                <DeviceIcon device={device} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium">{device.name}</span>
                  <span className="block text-[13px] text-muted">
                    {device.details?.agentVersion} to {latest}
                  </span>
                </span>
                <Button small onClick={() => setAsking([device])}>
                  Update
                </Button>
              </li>
            ))}
          </ul>
          {all.length > behind.length && (
            <p className="px-4 py-2.5 text-muted">
              {all.length - behind.length} more are not listed here. Update these first.
            </p>
          )}
        </Loaded>
      </Card>
      <Card title="Releases On This Hub">
        <Loaded of={releases} empty={releases.data?.length === 0 && "No Releases Yet"}>
          <DataTable
            rows={releases.data ?? []}
            rowKey={({ version }) => version}
            columns={[
              {
                label: "Version",
                cell: (release) => (
                  <span className="flex items-center gap-2 text-sm font-medium">
                    {release.version}
                    {release.latest && <Pill tone="accent">Latest</Pill>}
                  </span>
                ),
              },
              { label: "Files", className: "text-muted", cell: files },
              {
                label: "Added",
                className: "whitespace-nowrap text-muted",
                cell: ({ importedAt }) => when(importedAt),
              },
            ]}
            card={(release) => (
              <>
                <p className="flex items-center gap-2 font-medium">
                  {release.version}
                  {release.latest && <Pill tone="accent">Latest</Pill>}
                </p>
                <p className="text-[13px] text-muted">{files(release)}</p>
              </>
            )}
          />
        </Loaded>
      </Card>
      {asking && latest && (
        <Confirm
          title={`Update To ${latest}`}
          action="Update"
          onClose={() => setAsking(undefined)}
          onConfirm={() =>
            send.mutateAsync({
              deviceIds: asking.map(({ id }) => id),
              capability: "agent.update",
              arguments: { version: latest },
            })
          }
        >
          The agent installs the signed release on {asking.map(({ name }) => name).join(", ")}.
        </Confirm>
      )}
    </>
  );
};
