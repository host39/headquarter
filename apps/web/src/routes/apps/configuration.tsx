import type { AppAccess, AppDto } from "@headquarter/contracts";
import { useQuery } from "@tanstack/react-query";
import { fetchAppConfiguration, fetchDetectedContainers } from "@web/api/apps";
import { AppDetailsDialog, keptText } from "@web/components/App/AppDialogs";
import { AppIcon } from "@web/components/App/AppIcon";
import { AccessPill, AppStatusPill } from "@web/components/App/AppStatus";
import { ButtonLink } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { PageHeader } from "@web/components/Layout/PageHeader";
import { Pill } from "@web/components/Pill";
import { Loaded } from "@web/components/Suspense/Loaded";
import { DataTable } from "@web/components/Table/DataTable";
import { REFRESH_MS } from "@web/hooks/data";
import { useRowKeys } from "@web/lib/shortcuts";
import { when } from "@web/lib/time";
import path from "@web/routes/path";
import { type FC, useState } from "react";
import { LuEye, LuFile } from "react-icons/lu";

const AppConfigurationPage: FC = () => {
  const configuration = useQuery({
    queryKey: ["apps", "configuration"],
    queryFn: fetchAppConfiguration,
    refetchInterval: REFRESH_MS,
  });
  const [key, setKey] = useState<string>();
  useRowKeys();
  const { data } = configuration;
  const opened = data?.apps.find((app) => app.key === key);
  const counts: [AppAccess, number][] = data
    ? [
        ["public", data.counts.public],
        ["signed-in", data.counts.signedIn],
        ["managers", data.counts.managers],
        ["administrators", data.counts.administrators],
      ]
    : [];
  const kept = (app: AppDto) => keptText(app, data?.logsEnabled ?? false);
  return (
    <>
      <PageHeader
        title="App Configuration"
        back={{ to: path.apps, name: "Apps" }}
        actions={
          <ButtonLink to={path.signedOutPreview}>
            <LuEye aria-hidden />
            Preview Signed-Out Page
          </ButtonLink>
        }
      />
      <Loaded of={configuration}>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-x-6 gap-y-2 text-[13px]">
          <div className="flex flex-wrap gap-x-4 gap-y-2">
            {counts.map(([access, number]) => (
              <span key={access} className="flex items-center gap-2 text-muted">
                <AccessPill access={access} />
                {number}
              </span>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <LuFile aria-hidden className="text-muted" />
            {data?.path ? <code className="font-mono">{data.path}</code> : "No Apps File"}
            {data?.loadedAt && <span className="text-muted">Loaded {when(data.loadedAt)}</span>}
            {data?.path && !data.error && <Pill tone="up">No Errors</Pill>}
          </div>
        </div>
        {data?.error && (
          <p role="alert" className="mb-3 rounded-xl bg-down-tint px-4 py-3 text-down-fg">
            {data.error.line !== null && `Line ${data.error.line}: `}
            {data.error.message} The last good list stays in use.
          </p>
        )}
        <section className="card overflow-hidden">
          <Loaded of={configuration} empty={data?.apps.length === 0 && "No Apps In The File"}>
            <DataTable
              rows={data?.apps ?? []}
              rowKey={(app) => app.key}
              columns={[
                {
                  label: "App",
                  cell: (app) => (
                    <button
                      type="button"
                      data-row
                      onClick={() => setKey(app.key)}
                      className="flex items-center gap-3 text-sm font-medium"
                    >
                      <AppIcon warn app={app} className="size-7" />
                      {app.name}
                    </button>
                  ),
                },
                {
                  label: "Address",
                  cell: ({ address }) => <span className="font-mono">{address}</span>,
                },
                {
                  label: "Who Can See It",
                  cell: ({ details }) => details && <AccessPill access={details.access} />,
                },
                {
                  label: "Health Check",
                  className: "text-muted",
                  cell: ({ details }) =>
                    details?.healthCheck ? (
                      <span className="font-mono">{details.healthCheck}</span>
                    ) : (
                      "Off"
                    ),
                },
                {
                  label: "Status",
                  cell: ({ status }) =>
                    status ? <AppStatusPill status={status} /> : "Not Checked",
                },
                { label: "Logs Kept", cell: kept },
              ]}
              card={(app) => (
                <button
                  type="button"
                  data-row
                  onClick={() => setKey(app.key)}
                  className="flex w-full items-center gap-3 text-left"
                >
                  <AppIcon warn app={app} className="size-9" />
                  <span className="min-w-0 flex-1">
                    <span className="block font-medium">{app.name}</span>
                    <span className="block truncate text-[13px] text-muted">{app.address}</span>
                  </span>
                  {app.details && <AccessPill access={app.details.access} />}
                </button>
              )}
            />
          </Loaded>
        </section>
        <DetectedContainers />
      </Loaded>
      {opened && (
        <AppDetailsDialog
          app={opened}
          logsEnabled={data?.logsEnabled ?? false}
          onClose={() => setKey(undefined)}
        />
      )}
    </>
  );
};

/** Containers that no app in the file links to yet. */
const DetectedContainers: FC = () => {
  const { data } = useQuery({ queryKey: ["apps", "containers"], queryFn: fetchDetectedContainers });
  if (!data?.length) return null;
  return (
    <Card title="Containers Without An App" note={data.length} className="mt-5">
      <DataTable
        rows={data}
        rowKey={({ deviceId, container }) => `${deviceId} ${container.engine} ${container.name}`}
        columns={[
          { label: "Container", cell: ({ container }) => container.name },
          { label: "Device", cell: ({ deviceName }) => deviceName },
          {
            label: "Image",
            cell: ({ container }) => <span className="font-mono">{container.image}</span>,
          },
          { label: "State", cell: ({ container }) => container.state },
        ]}
        card={({ container, deviceName }) => (
          <>
            <p className="font-medium">{container.name}</p>
            <p className="text-[13px] break-all text-muted">
              {deviceName} · {container.image}
            </p>
          </>
        )}
      />
    </Card>
  );
};

export default AppConfigurationPage;
