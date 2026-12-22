import type { AppDto, AppLogsDto } from "@headquarter/contracts";
import { useQuery } from "@tanstack/react-query";
import { fetchAppLogs, pinApp } from "@web/api/apps";
import { AppIcon } from "@web/components/App/AppIcon";
import { AccessPill, AppStatusPill } from "@web/components/App/AppStatus";
import { appLink } from "@web/components/App/AppTile";
import { Button, ButtonLink } from "@web/components/Button/Button";
import { Fact } from "@web/components/Card/Card";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Pill } from "@web/components/Pill";
import { useDevices } from "@web/hooks/data";
import { useChange } from "@web/hooks/useChange";
import { keyed } from "@web/lib/logs";
import { count, hostOf } from "@web/lib/text";
import { ago, toSeconds } from "@web/lib/time";
import path, { devicePath } from "@web/routes/path";
import type { FC } from "react";
import { LuExternalLink, LuFile } from "react-icons/lu";
import { Link } from "react-router-dom";

const SOURCES: Record<string, string> = {
  docker: "Docker",
  podman: "Podman",
  journal: "Journal",
  file: "Log File",
};

const LINES = 5;

export function usePin() {
  return useChange(({ key, pinned }: AppDto) => pinApp(key, !pinned), ["apps"]);
}

type AppDialogProps = { app: AppDto; onClose: () => void };

/** What a tile opens: what the app is, and more of it for administrators. */
export const AppDialog: FC<AppDialogProps> = ({ app, onClose }) => {
  const pin = usePin();
  const { details } = app;
  const running = details?.containers.filter(({ container }) => container) ?? [];
  return (
    <Dialog
      title={app.name}
      note={hostOf(app.address)}
      icon={<AppIcon app={app} className="size-10" />}
      onClose={onClose}
      footer={
        <>
          <Button className="mr-auto" onClick={() => pin.mutate(app)}>
            {app.pinned ? "Unpin" : "Pin"}
          </Button>
          {!app.newTab && (
            <OpenLink app={{ ...app, newTab: true }}>
              Open In New Tab
              <LuExternalLink aria-hidden />
            </OpenLink>
          )}
          <OpenLink app={app} primary>
            Open
            {app.newTab && <LuExternalLink aria-hidden />}
          </OpenLink>
        </>
      }
    >
      {app.description && <p className="mb-3">{app.description}</p>}
      <Fact name="Status">
        {app.status ? <AppStatusPill status={app.status} /> : "Not Checked"}
      </Fact>
      {details?.health && (
        <Fact name="Last Check">
          {[
            ago(details.health.checkedAt),
            details.health.error ?? `HTTP ${details.health.code}`,
            `${details.health.millis} ms`,
          ].join(" · ")}
        </Fact>
      )}
      {details && (
        <Fact name="Who Can See It">
          <AccessPill access={details.access} />
        </Fact>
      )}
      {running.map(({ deviceId, deviceName, container }) => (
        <Fact key={`${deviceId} ${container?.name}`} name="Runs On">
          <Link to={devicePath(deviceId, "containers")} className="text-link">
            {deviceName}
          </Link>{" "}
          · {container?.name} · {container?.state}
        </Fact>
      ))}
      {details && (details.logs || running.length > 0) && <RecentLines app={app} />}
    </Dialog>
  );
};

const OpenLink: FC<{ app: AppDto; primary?: boolean; children: React.ReactNode }> = ({
  app,
  primary,
  children,
}) => (
  <a
    {...appLink(app)}
    className={`inline-flex h-11 items-center justify-center gap-2 rounded-lg border px-4 font-medium md:h-9 ${
      primary
        ? "border-accent bg-accent text-on-accent hover:bg-accent-hover"
        : "border-line bg-surface hover:bg-neutral-tint"
    }`}
  >
    {children}
  </a>
);

/** The app's newest log lines, for administrators. */
const RecentLines: FC<{ app: AppDto }> = ({ app }) => {
  const { data } = useQuery({
    queryKey: ["app-logs", app.key],
    queryFn: () => fetchAppLogs(app.key),
  });
  if (!data?.lines.length) return null;
  return (
    <div className="mt-4">
      <div className="mb-2 flex items-center justify-between">
        <h3 className="font-medium">Recent Logs</h3>
        <ButtonLink small to={`${path.logs}?source=app:${encodeURIComponent(app.key)}`}>
          Open In Logs
        </ButtonLink>
      </div>
      <ol className="rounded-lg bg-neutral-tint p-3 font-mono text-xs">
        {keyed(data.lines.slice(0, LINES)).map(({ key, line }) => (
          <li key={key} className="truncate">
            <span className="text-muted">{toSeconds(line.time)}</span> {line.message}
          </li>
        ))}
      </ol>
    </div>
  );
};

const logsText = (logs: AppLogsDto, device: string | undefined) =>
  `${SOURCES[logs.source] ?? logs.source} on ${device ?? "Unknown Device"} · ${logs.name}`;

/** Days an app's lines stay, as App Configuration shows them. */
export function keptText({ details }: AppDto, logsEnabled: boolean): string {
  if (!details?.logs || !logsEnabled) return "Off";
  return details.logs.keepDays === null ? "Device Default" : count(details.logs.keepDays, "Day");
}

type AppDetailsDialogProps = AppDialogProps & { logsEnabled: boolean };

/** How the apps file configures an app. Nothing here can be edited. */
export const AppDetailsDialog: FC<AppDetailsDialogProps> = ({ app, logsEnabled, onClose }) => {
  const devices = useDevices().data;
  const { details } = app;
  if (!details) return null;
  const { logs } = details;
  const device = devices?.find(({ id }) => id === logs?.deviceId)?.name;
  const icon = app.icon ? `Built In · ${app.icon}` : "File On The Hub";
  return (
    <Dialog
      title={app.name}
      note={hostOf(app.address)}
      icon={<AppIcon app={app} className="size-10" />}
      onClose={onClose}
      footer={
        <Button variant="primary" onClick={onClose}>
          Close
        </Button>
      }
    >
      <div className="mb-1 flex justify-end">
        <Pill icon={<LuFile aria-hidden />}>Read Only</Pill>
      </div>
      <Fact name="Who Can See It">
        <AccessPill access={details.access} />
      </Fact>
      <Fact name="Icon">{app.icon || app.iconUrl ? icon : "None"}</Fact>
      <Fact name="Health Check">
        <span className="inline-flex flex-wrap items-center justify-end gap-2">
          {details.healthCheck ? <code className="font-mono">{details.healthCheck}</code> : "Off"}
          {app.status && <AppStatusPill status={app.status} />}
        </span>
      </Fact>
      {details.health?.error && <Fact name="Last Error">{details.health.error}</Fact>}
      <Fact name="Open In New Tab">{app.newTab ? "Yes" : "No"}</Fact>
      <Fact name="Logs">{logs ? logsText(logs, device) : "Off"}</Fact>
      <Fact name="Keep Logs">{keptText(app, logsEnabled)}</Fact>
    </Dialog>
  );
};
