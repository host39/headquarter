import { isAdministrator, useUser } from "@web/auth/session";
import { DeviceIcon } from "@web/components/Device/DeviceIcon";
import { DeviceMenu } from "@web/components/Device/DeviceMenu";
import { StatusPill } from "@web/components/Device/StatusPill";
import { PageHeader } from "@web/components/Layout/PageHeader";
import { Loaded } from "@web/components/Suspense/Loaded";
import { DataTable } from "@web/components/Table/DataTable";
import { useDevices, usePersonName } from "@web/hooks/data";
import { PLATFORMS } from "@web/lib/devices";
import { useRowKeys } from "@web/lib/shortcuts";
import { count } from "@web/lib/text";
import { when } from "@web/lib/time";
import { devicePath } from "@web/routes/path";
import type { FC } from "react";
import { Link } from "react-router-dom";

/** Devices that were rejected or revoked, until someone deletes them. */
const ArchivedPage: FC = () => {
  const administrator = isAdministrator(useUser());
  const devices = useDevices(true);
  const personName = usePersonName();
  const rows = devices.data ?? [];
  useRowKeys();
  return (
    <>
      <PageHeader title="Archived" note={devices.data && count(rows.length, "device")} />
      <section className="card overflow-hidden">
        <Loaded of={devices} empty={rows.length === 0 && "No Archived Devices"}>
          <DataTable
            rows={rows}
            rowKey={({ id }) => id}
            columns={[
              {
                label: "Device",
                cell: (device) => (
                  <Link
                    data-row
                    to={devicePath(device.id)}
                    className="flex items-center gap-3 text-sm font-medium"
                  >
                    <DeviceIcon device={device} />
                    {device.name}
                  </Link>
                ),
              },
              { label: "Type", cell: ({ platform }) => PLATFORMS[platform] },
              { label: "Status", cell: (device) => <StatusPill device={device} /> },
              {
                label: "Archived",
                className: "text-muted",
                cell: ({ archivedAt }) => archivedAt && when(archivedAt),
              },
              {
                label: "Owner",
                cell: ({ ownerId }) => (ownerId ? personName(ownerId) : "Nobody"),
              },
              {
                label: "",
                className: "text-right",
                cell: (device) => administrator && <DeviceMenu device={device} />,
              },
            ]}
            card={(device) => (
              <div className="flex items-center gap-3">
                <DeviceIcon device={device} />
                <Link data-row to={devicePath(device.id)} className="min-w-0 flex-1">
                  <span className="block truncate font-medium">{device.name}</span>
                  <span className="block text-[13px] text-muted">
                    {device.archivedAt && when(device.archivedAt)}
                  </span>
                </Link>
                <StatusPill device={device} />
                {administrator && <DeviceMenu device={device} />}
              </div>
            )}
          />
        </Loaded>
      </section>
    </>
  );
};

export default ArchivedPage;
