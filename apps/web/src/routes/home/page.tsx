import type { DeviceDto } from "@headquarter/contracts";
import { isAdministrator, useUser } from "@web/auth/session";
import { AppIcon } from "@web/components/App/AppIcon";
import { AppStatusDot, appStatusName } from "@web/components/App/AppStatus";
import { Button, ButtonLink } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Setting, Switch } from "@web/components/Form/Controls";
import { AttentionCard } from "@web/components/Home/AttentionCard";
import { ChangesCard } from "@web/components/Home/ChangesCard";
import { HOME_CARDS, type HomeCard, useHiddenCards } from "@web/components/Home/cards";
import { GlanceCard } from "@web/components/Home/GlanceCard";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { useOpen } from "@web/components/Shell/ShellContext";
import { Loaded } from "@web/components/Suspense/Loaded";
import { useAppPins, usePinnedApps } from "@web/features/app-pins/context";
import { PinNotice } from "@web/features/app-pins/PinNotice";
import { useDevices, useReports, useReportsFailed } from "@web/hooks/data";
import { useWeekOfChanges } from "@web/hooks/useActivity";
import { type Change, tell } from "@web/lib/activity";
import { type Attention, attentionOf } from "@web/lib/attention";
import { statusOf } from "@web/lib/devices";
import { useRowKeys } from "@web/lib/shortcuts";
import { toLongDate } from "@web/lib/time";
import path from "@web/routes/path";
import { type FC, useState } from "react";
import { LuPlus } from "react-icons/lu";
import { Link } from "react-router-dom";

const PINNED = 6;

function greeting(hour: number): string {
  if (hour < 5 || hour >= 18) return "Good Evening";
  return hour < 12 ? "Good Morning" : "Good Afternoon";
}

type StatProps = { name: string; value: string | number; note: string; to: string; tone?: string };

const Stat: FC<StatProps> = ({ name, value, note, to, tone = "" }) => (
  <Link to={to} className="card block min-w-0 px-4 py-3.5 hover:border-control">
    <span className="block text-[13px] text-muted">{name}</span>
    <span className={`block font-heading text-2xl font-semibold ${tone}`}>{value}</span>
    <span className="block truncate text-[13px] text-muted">{note}</span>
  </Link>
);

/** `4 applied, 1 failed`, without the ones that did not happen. */
const tally = (counts: [number, string][], none: string) =>
  counts
    .filter(([number]) => number > 0)
    .map(([number, word]) => `${number} ${word}`)
    .join(", ") || none;

const PinnedApps: FC = () => {
  const apps = usePinnedApps();
  const { view } = useAppPins();
  const showEmpty = view.kind === "legacy" || view.kind === "ready";
  const pinned = (apps.data ?? []).filter((app) => app.pinned);
  return (
    <Card
      title="Pinned Apps"
      actions={
        <ButtonLink small to={path.apps}>
          All Apps
        </ButtonLink>
      }
    >
      <div className="empty:hidden p-3">
        <PinNotice />
      </div>
      <Loaded of={apps} empty={showEmpty && pinned.length === 0 && "Pin Apps On The Apps Screen"}>
        <ul className="grid grid-cols-2 gap-2 p-3">
          {pinned.slice(0, PINNED).map((app) => (
            <li key={app.key} className="min-w-0">
              <Link
                to={`${path.apps}?app=${encodeURIComponent(app.key)}`}
                className="flex h-full items-center gap-2.5 rounded-lg border border-line p-2.5 hover:border-control"
              >
                <AppIcon app={app} />
                <span className="min-w-0">
                  <span className="block truncate font-medium">{app.name}</span>
                  {app.status && (
                    <span className="flex items-center gap-1.5 text-xs text-muted">
                      <span aria-hidden>
                        <AppStatusDot status={app.status} className="size-1.75" />
                      </span>
                      {appStatusName(app.status)}
                    </span>
                  )}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      </Loaded>
    </Card>
  );
};

const UpdatesStat: FC<{ active: DeviceDto[] }> = ({ active }) => {
  const updates = active.filter(({ details }) => details?.needsUpdate);
  const noRelease = active.some(({ details }) => details?.needsUpdate === null);
  // Managers get no details of other people's devices, so nothing is known about their agents.
  const hidden = active.some(({ details }) => !details);
  const note = noRelease
    ? "No release on the hub"
    : updates.map((device) => device.name).join(", ") ||
      (hidden ? "Other people's devices are not shown to you" : "All up to date");
  return (
    <Stat
      name="Agent Updates"
      value={noRelease || (hidden && updates.length === 0) ? "Unknown" : updates.length}
      note={note}
      to={path.devices}
      tone={updates.length > 0 ? "text-accent-hover" : ""}
    />
  );
};

type StatsProps = {
  active: DeviceDto[];
  items: Attention[];
  changes: Change[];
  changesLoaded: boolean;
  /** What could not be loaded, so the figures may lack some. */
  missing: string;
};

const Stats: FC<StatsProps> = ({ active, items, changes, changesLoaded, missing }) => {
  const having = (status: string) => active.filter((device) => statusOf(device) === status).length;
  const pending = items.filter(({ what }) => what === "pending" || what === "waiting").length;
  const ended = (outcome: string) =>
    changes.filter(({ entry }) => tell(entry, String).outcome === outcome).length;
  return (
    <div className="mb-5 grid grid-cols-2 gap-3 md:gap-4 xl:grid-cols-4">
      <Stat
        name="Devices Online"
        value={`${having("online")} of ${active.length}`}
        note={tally(
          [
            [having("stale"), "stale"],
            [having("offline"), "offline"],
          ],
          active.length > 0 ? "All online" : "No devices yet"
        )}
        to={path.devices}
      />
      <Stat
        name="Needs Attention"
        value={missing && items.length === 0 ? "Unknown" : items.length}
        note={
          missing
            ? `Not loaded: ${missing}`
            : pending > 0
              ? `${pending} waiting for approval`
              : "Nothing waits for approval"
        }
        to={path.home}
        tone={items.length > 0 ? "text-degraded" : ""}
      />
      <Stat
        name="Changes This Week"
        value={changesLoaded ? changes.length : "Unknown"}
        note={
          !changesLoaded
            ? "Not loaded"
            : tally(
                [
                  [ended("applied"), "applied"],
                  [ended("failed"), "failed"],
                  [ended("refused"), "refused"],
                ],
                "None finished"
              )
        }
        to={`${path.activity}?outcome=changes`}
      />
      <UpdatesStat active={active} />
    </div>
  );
};

const HomePage: FC = () => {
  const user = useUser();
  const administrator = isAdministrator(user);
  const open = useOpen();
  const query = useDevices();
  const devices = query.data ?? [];
  const reports = useReports(devices);
  const reportsFailed = useReportsFailed(devices);
  const week = useWeekOfChanges();
  const changes = week.data ?? [];
  const { shows, toggle } = useHiddenCards();
  const [customizing, setCustomizing] = useState(false);
  useRowKeys();

  const now = new Date();
  const name = (user.displayName || user.username).split(" ")[0];
  const active = devices.filter(({ state }) => state === "active");
  const items = attentionOf(devices, reports, changes, user.id);
  // Without these, "nothing to do" would be a guess.
  const missing = [
    (week.data === undefined || week.isError) && "changes",
    reportsFailed && "reports",
  ]
    .filter((part) => part !== false)
    .join(" and ");

  return (
    <>
      <PageTitle />
      <header className="mb-5 flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-[13px] text-muted">{toLongDate(now)}</p>
          <h1 className="page-heading">
            {greeting(now.getHours())}, {name}
          </h1>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => setCustomizing(true)}>Customize Home</Button>
          {administrator && (
            <Button variant="primary" onClick={() => open({ what: "enroll" })}>
              <LuPlus aria-hidden />
              Enroll Device
            </Button>
          )}
        </div>
      </header>
      <Loaded of={query}>
        <Stats
          active={active}
          items={items}
          changes={changes}
          changesLoaded={week.data !== undefined && !week.isError}
          missing={missing}
        />
        <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_21.25rem]">
          <div className="grid min-w-0 gap-5 empty:hidden">
            {shows("attention") && (
              <AttentionCard items={items} reports={reports} missing={missing} />
            )}
            {shows("devices") && active.length > 0 && (
              <GlanceCard devices={devices} reports={reports} />
            )}
          </div>
          <div className="grid min-w-0 gap-5 empty:hidden">
            {shows("apps") && <PinnedApps />}
            {shows("changes") && <ChangesCard of={week} changes={changes} devices={devices} />}
          </div>
        </div>
      </Loaded>
      {customizing && (
        <Dialog
          title="Customize Home"
          onClose={() => setCustomizing(false)}
          footer={
            <Button variant="primary" onClick={() => setCustomizing(false)}>
              Done
            </Button>
          }
        >
          {(Object.entries(HOME_CARDS) as [HomeCard, string][]).map(([card, title]) => (
            <Setting key={card} name={title}>
              <Switch label={title} checked={shows(card)} onChange={() => toggle(card)} />
            </Setting>
          ))}
        </Dialog>
      )}
    </>
  );
};

export default HomePage;
