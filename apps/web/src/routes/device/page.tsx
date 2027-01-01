import type { DeviceDto, TelemetryDto } from "@headquarter/contracts";
import { useQuery } from "@tanstack/react-query";
import { ApiError } from "@web/api/client";
import { fetchDevice } from "@web/api/devices";
import { isAdministrator, useUser } from "@web/auth/session";
import { ActivityTable } from "@web/components/Activity/ActivityTable";
import { Button } from "@web/components/Button/Button";
import { Card, Fact } from "@web/components/Card/Card";
import { Approval } from "@web/components/Device/Approval";
import { DeviceIcon } from "@web/components/Device/DeviceIcon";
import { DeviceMenu } from "@web/components/Device/DeviceMenu";
import { FirewallSummary, FirewallTab } from "@web/components/Device/FirewallTab";
import {
  ContainersTab,
  HistoryTab,
  OverviewTab,
  systemText,
} from "@web/components/Device/HealthTabs";
import { LogsTab } from "@web/components/Device/LogsTab";
import { PermissionsTab } from "@web/components/Device/PermissionsTab";
import { Dns, HostEntries, Reported, StaticRoutes } from "@web/components/Device/RouterTabs";
import { StatusPill } from "@web/components/Device/StatusPill";
import { AnswerChange, CancelChange } from "@web/components/Home/AttentionCard";
import { BackLink } from "@web/components/Layout/PageHeader";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { Pill } from "@web/components/Pill";
import { Loaded } from "@web/components/Suspense/Loaded";
import { REFRESH_MS, useCommands, usePersonName, useReads, useTelemetry } from "@web/hooks/data";
import { useCurrentInView } from "@web/hooks/useCurrentInView";
import { changeText, sentBy } from "@web/lib/activity";
import { copy } from "@web/lib/copy";
import { kindName, PLATFORMS } from "@web/lib/devices";
import { addresses } from "@web/lib/fields";
import { useRowKeys, useShortcut } from "@web/lib/shortcuts";
import { ago, when } from "@web/lib/time";
import NotFoundPage from "@web/routes/not-found/page";
import path, { devicePath } from "@web/routes/path";
import type { FC, ReactNode } from "react";
import { LuLock, LuShield, LuSquareTerminal } from "react-icons/lu";
import { NavLink, useParams } from "react-router-dom";

type TabProps = {
  device: DeviceDto;
  report: TelemetryDto | undefined;
  canPreviewFirewall?: boolean;
};
type Tab = { key: string; name: string; Content: FC<TabProps> };

const DeviceActivity: FC<TabProps> = ({ device }) => (
  <ActivityTable device query={{ deviceId: device.id }} />
);

const Leases: FC<TabProps> = ({ report }) => (
  <Reported
    report={report}
    fieldId="router.leases"
    nothing="No DHCP Leases"
    columns={[
      ["Address", "address"],
      ["Hostname", "hostname"],
      ["MAC Address", "mac"],
    ]}
  />
);

const Peers: FC<TabProps> = ({ report }) => (
  <Reported
    report={report}
    fieldId="router.peers"
    nothing="No WireGuard Peers"
    columns={[
      ["Public Key", "key"],
      ["Interface", "interface"],
      ["Endpoint", "endpoint"],
      ["Last Handshake", "handshake"],
    ]}
  />
);

const Firewall: FC<TabProps> = ({ report }) => (
  <Reported
    report={report}
    fieldId="router.firewall"
    nothing="No Firewall Zones"
    columns={[
      ["Zone", "zone"],
      ["Input", "input"],
      ["Output", "output"],
      ["Forward", "forward"],
    ]}
  />
);

const OVERVIEW: Tab = { key: "", name: "Overview", Content: OverviewTab };
const HISTORY: Tab = { key: "history", name: "History", Content: HistoryTab };
const LOGS: Tab = { key: "logs", name: "Logs", Content: LogsTab };
const PERMISSIONS: Tab = { key: "permissions", name: "Permissions", Content: PermissionsTab };
const ACTIVITY: Tab = { key: "activity", name: "Activity", Content: DeviceActivity };

const LINUX_FIREWALL: Tab = { key: "firewall", name: "Firewall", Content: FirewallTab };

const TABS: Record<DeviceDto["platform"], Tab[]> = {
  linux: [
    OVERVIEW,
    HISTORY,
    { key: "containers", name: "Containers", Content: ContainersTab },
    LOGS,
    PERMISSIONS,
    ACTIVITY,
  ],
  openwrt: [
    OVERVIEW,
    { key: "hosts", name: "Host Entries", Content: HostEntries },
    { key: "dns", name: "DNS", Content: Dns },
    { key: "routes", name: "Static Routes", Content: StaticRoutes },
    { key: "leases", name: "DHCP Leases", Content: Leases },
    { key: "peers", name: "WireGuard Peers", Content: Peers },
    { key: "firewall", name: "Firewall", Content: Firewall },
    LOGS,
    PERMISSIONS,
    ACTIVITY,
  ],
  android: [OVERVIEW, HISTORY, PERMISSIONS, ACTIVITY],
  windows: [OVERVIEW, HISTORY, PERMISSIONS, ACTIVITY],
  macos: [OVERVIEW, HISTORY, LOGS, PERMISSIONS, ACTIVITY],
};

const TabBar: FC<{ device: DeviceDto; tabs: Tab[] }> = ({ device, tabs }) => {
  const { tab = "" } = useParams();
  const row = useCurrentInView(tab);
  return (
    <nav
      ref={row}
      aria-label="Device"
      className="mb-5 flex gap-2 overflow-x-auto max-md:-mx-4 max-md:px-4 md:gap-6 md:border-b md:border-line"
    >
      {tabs.map(({ key, name }) => (
        <NavLink
          key={key}
          to={devicePath(device.id, key)}
          end
          replace
          className="flex h-10 shrink-0 items-center rounded-lg border border-line px-3 font-medium whitespace-nowrap text-muted hover:text-fg aria-[current=page]:bg-accent-tint aria-[current=page]:text-fg md:-mb-px md:rounded-none md:border-0 md:border-b-2 md:border-transparent md:px-0.5 md:aria-[current=page]:border-accent md:aria-[current=page]:bg-transparent"
        >
          {name}
        </NavLink>
      ))}
    </nav>
  );
};

type HeaderProps = TabProps & { actions: ReactNode };

const DeviceHeader: FC<HeaderProps> = ({ device, report, actions }) => {
  const user = useUser();
  const personName = usePersonName();
  const { details } = device;
  const agent =
    details &&
    `Agent ${details.agentVersion}${details.needsUpdate === false ? ", Up To Date" : ""}`;
  const facts = [
    kindName(device, report),
    ...systemText(report),
    device.ownerId ? `Owner ${personName(device.ownerId)}` : "No Owner",
    agent,
    !device.online && device.state === "active" && `Last seen ${ago(device.lastSeenAt)}`,
  ];
  return (
    <header className="mb-4">
      <PageTitle page={device.name} />
      <BackLink
        to={device.archivedAt ? path.archived : path.devices}
        name={device.archivedAt ? "Archived" : "Devices"}
      />
      <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-3">
        <DeviceIcon large device={device} report={report} />
        <div className="min-w-0 flex-1 basis-60">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <h1 className="page-heading break-words">{device.name}</h1>
            <StatusPill device={device} />
            {device.readOnly ? (
              <Pill icon={<LuLock aria-hidden />}>Read Only</Pill>
            ) : (
              <Pill tone="accent" icon={<LuShield aria-hidden />}>
                Changes Allowed
              </Pill>
            )}
            {device.ownerId === user.id && <Pill>You Own This Device</Pill>}
          </div>
          <p className="text-[13px] text-muted">{facts.filter(Boolean).join(" · ")}</p>
        </div>
        <div className="flex gap-2 max-md:w-full">{actions}</div>
      </div>
    </header>
  );
};

/** What is known of a device that waits, was turned away, or belongs to someone else. */
const DeviceFacts: FC<{ device: DeviceDto }> = ({ device }) => {
  const { details } = device;
  return (
    <Card title="Device" padded className="max-w-xl">
      <Fact name="Device Type">{PLATFORMS[device.platform]}</Fact>
      {details && <Fact name="Hostname">{details.hostname}</Fact>}
      {details?.address && <Fact name="Address">{details.address}</Fact>}
      {details && (
        <Fact name="Key Fingerprint">
          <code className="font-mono text-xs break-all">{details.fingerprint}</code>
        </Fact>
      )}
      <Fact name="Enrolled">{when(device.createdAt)}</Fact>
      <Fact name="Last Seen">{ago(device.lastSeenAt)}</Fact>
      {device.archivedAt && <Fact name="Archived">{when(device.archivedAt)}</Fact>}
    </Card>
  );
};

/** Changes not sent yet: the owner answers the ones that ask, anyone else here may cancel. */
const WaitingChanges: FC<{ device: DeviceDto }> = ({ device }) => {
  const owner = useUser().id === device.ownerId;
  const waiting = (useCommands(device.id).data ?? []).filter(
    ({ state }) => state === "awaitingOwner" || state === "queued"
  );
  return waiting.map(({ id, state, capability, arguments: input, requestedByName }) => (
    <section
      key={id}
      className="mb-3 flex flex-wrap items-center gap-3 rounded-xl border border-line bg-accent-tint px-4 py-3"
    >
      <p className="min-w-48 flex-1 font-medium">
        {changeText(capability, input) + sentBy(requestedByName)}
        <span className="block text-[13px] font-normal text-muted">
          {state === "queued" ? "Waiting for the device" : "Waiting for the owner"}
        </span>
      </p>
      <div className="flex gap-2 max-md:w-full">
        {owner && state === "awaitingOwner" ? (
          <AnswerChange command={id} />
        ) : (
          <CancelChange command={id} />
        )}
      </div>
    </section>
  ));
};

type DeviceScreenProps = { device: DeviceDto; tab: Tab; tabs: Tab[]; canPreviewFirewall: boolean };

const DeviceScreen: FC<DeviceScreenProps> = ({ device, tab, tabs, canPreviewFirewall }) => {
  const user = useUser();
  const administrator = isAdministrator(user);
  const reads = useReads();
  const readable = device.state === "active" && reads(device);
  const report = useTelemetry(device.id, readable).data;

  const [local, vpn] = addresses(report);
  const address = device.platform === "android" ? undefined : (local ?? vpn);
  const copySsh = address && (() => copy(`ssh ${address}`, `Copied: ssh ${address}`));
  useShortcut("c", copySsh || undefined);
  return (
    <>
      <DeviceHeader
        device={device}
        report={report}
        actions={
          <>
            {copySsh && (
              <Button className="max-md:flex-1" onClick={copySsh}>
                <LuSquareTerminal aria-hidden />
                Copy SSH Command
              </Button>
            )}
            {device.state === "pending" && <Approval device={device} keys />}
            {administrator && <DeviceMenu device={device} />}
          </>
        }
      />
      {readable ? (
        <>
          {(administrator || device.ownerId === user.id) && <WaitingChanges device={device} />}
          <TabBar device={device} tabs={tabs} />
          {tab.key === "" && tabs.includes(LINUX_FIREWALL) && <FirewallSummary device={device} />}
          <tab.Content device={device} report={report} canPreviewFirewall={canPreviewFirewall} />
        </>
      ) : (
        <DeviceFacts device={device} />
      )}
    </>
  );
};

const DevicePage: FC = () => {
  const { id = "", tab = "" } = useParams();
  const administrator = isAdministrator(useUser());
  const query = useQuery({
    queryKey: ["devices", id, "device"],
    queryFn: () => fetchDevice(id),
    refetchInterval: REFRESH_MS,
  });
  useRowKeys();
  // Other details may remain visible during a failed refresh. Drop the scoped integration.
  const device =
    query.isError && query.data?.palladium ? { ...query.data, palladium: undefined } : query.data;
  const tabs = device ? TABS[device.platform] : [];
  const visibleTabs =
    device?.platform === "linux" && administrator && device.palladium
      ? [...tabs, LINUX_FIREWALL]
      : tabs;
  const current = visibleTabs.find(({ key }) => key === tab);
  const missing = query.error instanceof ApiError && query.error.status === 404;
  if (missing || (device && !current)) return <NotFoundPage />;
  return (
    <Loaded of={query}>
      {device && current && (
        <DeviceScreen
          device={device}
          tab={current}
          tabs={visibleTabs}
          canPreviewFirewall={!query.isError}
        />
      )}
    </Loaded>
  );
};

export default DevicePage;
