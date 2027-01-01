import type { DeviceDto, FirewallPolicyDto, FirewallStatusDto } from "@headquarter/contracts";
import { ApiError } from "@web/api/client";
import { fetchFirewallPolicy, fetchFirewallStatus } from "@web/api/firewall";
import type { PreviewTarget, RuleMode } from "@web/api/firewallPreview";
import { useUser } from "@web/auth/session";
import { Button, ButtonLink } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { ContainerFirewallPolicy } from "@web/components/Device/ContainerFirewallPolicy";
import { FirewallActivity } from "@web/components/Device/FirewallActivity";
import { FirewallRulePreview, RULE_MODE_NAMES } from "@web/components/Device/FirewallRulePreview";
import { PalladiumLink } from "@web/components/Device/PalladiumLink";
import { usePageVisibility } from "@web/hooks/usePageVisibility";
import { reveal } from "@web/lib/reveal";
import { devicePath } from "@web/routes/path";
import { useCallback, useEffect, useState, useSyncExternalStore } from "react";
import { LuRefreshCw } from "react-icons/lu";

const MESSAGES = {
  offline:
    "Device offline. Firewall rules and network activity are stored on this device. Reconnect it to view traffic or manage rules.",
  stopped: "The firewall service is stopped on this device.",
  denied: "You don’t have access to this firewall information.",
  incompatible: "This firewall service version is incompatible with Headquarter.",
  unsupportedAgent: "This device Agent does not support live firewall reads.",
  unavailable: "The firewall did not respond. Try refreshing in a moment.",
  changed: "Firewall policy changed during the read. Refresh to see the current rules.",
  oversized: "This firewall policy is too large to display.",
} satisfies Record<
  Exclude<FirewallStatusDto["state"] | FirewallPolicyDto["state"], "available">,
  string
>;

const COVERAGE = {
  active: "Active",
  inactive: "Inactive",
  unsupported: "Unsupported",
  offline: "Offline",
};
const REASONS = {
  firstPacketUnverified: "First packet unverified",
  containerStopped: "Container stopped",
  runtimeOffline: "Runtime offline",
  missingContainer: "Container missing",
  repairBinding: "Binding needs repair",
  unbound: "Unbound",
};

const CONTAINER_POLICY_AGE_MS = 30_000;

type Policy = Extract<FirewallPolicyDto, { state: "available" }>["policy"];
type Snapshot = {
  status: FirewallStatusDto;
  policy?: FirewallPolicyDto;
  readAt: Date;
};

function readFailure(error: unknown): { state: "denied" | "unavailable" } {
  const state =
    error instanceof ApiError &&
    (error.status === 401 || error.status === 403 || error.status === 404)
      ? "denied"
      : "unavailable";
  return { state };
}

async function readPolicy(
  id: string,
  refresh: boolean,
  signal: AbortSignal,
  withDestinations: boolean,
  containerBindings: boolean
) {
  const request = () =>
    fetchFirewallPolicy(id, refresh, signal, withDestinations, containerBindings).catch(
      readFailure
    );
  const policy = await request();
  if (signal.aborted || policy.state !== "unavailable") return policy;
  // A status reply can arrive just before the Agent has opened its next poll.
  await new Promise((resolve) => setTimeout(resolve, 750));
  return signal.aborted ? policy : request();
}

function Notice({ children }: { children: string }) {
  return (
    <p className="px-4 py-4 text-sm text-muted" role="status">
      {children}
    </p>
  );
}

function StatusReading({
  status,
  readAt,
}: {
  status: Extract<FirewallStatusDto, { state: "available" }>["status"];
  readAt: Date;
}) {
  return (
    <div className="space-y-1 px-4 py-3 text-sm" role="status">
      <p className="font-medium">
        {status.enforcing ? "Enforcing" : status.on ? "On, enforcement inactive" : "Off"}
      </p>
      <p className="text-muted">
        Checked at <time dateTime={readAt.toISOString()}>{readAt.toLocaleTimeString()}</time>
      </p>
    </div>
  );
}

type Workload = Policy["workloads"][number];
type Rule = Policy["rules"][number];
type OpenPreview = { name: string; mode: RuleMode; target: PreviewTarget };

function previewTarget(revision: string, rule: Rule, workload: Workload | undefined) {
  if (!revision) return undefined;
  const { target } = rule;
  if (target.kind === "application") {
    return { target, expected_revision: revision, expected_incarnation: null };
  }
  // An unbound or offline workload has no current enforceable identity for a preview.
  if (
    rule.coverage === "unsupported" &&
    workload?.reason === "firstPacketUnverified" &&
    workload.coverage === "unsupported" &&
    workload.runtime &&
    workload.instance &&
    workload.ownerUid !== null &&
    workload.incarnation
  ) {
    return { target, expected_revision: revision, expected_incarnation: workload.incarnation };
  }
}

function Rules({
  policy,
  id,
  canPreview,
  visible,
  onReload,
}: {
  policy: Policy;
  id: string;
  canPreview: boolean;
  visible: boolean;
  onReload: () => void;
}) {
  const [opened, setOpened] = useState<OpenPreview>();
  const [needsReload, setNeedsReload] = useState(false);
  const close = useCallback(() => setOpened(undefined), []);
  const workloads = new Map(
    policy.workloads.map((workload) => [`${workload.target.kind}:${workload.target.id}`, workload])
  );
  const showActions = canPreview && visible && !needsReload;
  const columns = showActions
    ? "md:grid-cols-[minmax(0,2fr)_repeat(3,minmax(0,1fr))_auto]"
    : "md:grid-cols-[minmax(0,2fr)_repeat(3,minmax(0,1fr))]";
  return (
    <>
      <Card title="Target Rules" note={policy.rules.length}>
        {policy.rules.length === 0 ? (
          <Notice>No application or container rules.</Notice>
        ) : (
          <ul className="divide-y divide-line">
            {policy.rules.map((rule) => {
              const { target, savedMode, effectiveMode, coverage, pending, reason } = rule;
              const key = `${target.kind}:${target.id}`;
              const workload = workloads.get(key);
              const name = String(reveal(workload?.displayName || target.id));
              const preview =
                showActions && previewTarget(policy.revisions.rulesRevision, rule, workload);
              return (
                <li key={key} className={`grid gap-x-4 gap-y-2 px-4 py-3 text-sm ${columns}`}>
                  <div className="min-w-0">
                    <p className="break-all font-medium">{name}</p>
                    <p className="text-muted">
                      {target.kind === "container" ? "Container" : "Application"}
                    </p>
                  </div>
                  <div>
                    <span className="text-muted">Saved </span>
                    {savedMode ? RULE_MODE_NAMES[savedMode] : "No rule"}
                  </div>
                  <div>
                    <span className="text-muted">Effective </span>
                    {effectiveMode ? RULE_MODE_NAMES[effectiveMode] : "No rule"}
                  </div>
                  <div>
                    {COVERAGE[coverage]}
                    {pending && <p className="font-medium">Pending</p>}
                    {reason && <p className="text-muted">{REASONS[reason]}</p>}
                  </div>
                  {preview && (
                    <Button
                      small
                      className="justify-self-start md:justify-self-end"
                      aria-label={`Preview Rule for ${name}`}
                      onClick={() =>
                        setOpened({
                          name,
                          mode: savedMode ?? effectiveMode ?? "allow",
                          target: preview,
                        })
                      }
                    >
                      Preview Rule
                    </Button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </Card>
      {visible && opened && (
        <FirewallRulePreview
          deviceId={id}
          name={opened.name}
          mode={opened.mode}
          target={opened.target}
          onClose={close}
          onReload={onReload}
          onConflict={() => setNeedsReload(true)}
        />
      )}
      {!!policy.imageRules?.length && (
        <Card title="Container Image Rules" note={policy.imageRules.length}>
          <ul className="divide-y divide-line">
            {policy.imageRules.map(({ repository, savedMode, pending }) => (
              <li key={repository} className="px-4 py-3 text-sm">
                <p className="break-all font-medium">{String(reveal(repository))}</p>
                <span className="text-muted">Saved </span>
                {savedMode ? RULE_MODE_NAMES[savedMode] : "No rule"}
                {pending && <p className="font-medium">Pending</p>}
              </li>
            ))}
          </ul>
        </Card>
      )}
    </>
  );
}

function useLiveFirewall(id: string, readRules: boolean, containerView: boolean) {
  const [{ revision, withDestinations }, setRequest] = useState({
    revision: 0,
    withDestinations: false,
  });
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [stale, setStale] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function read() {
      const refresh = revision > 0;
      const status = await fetchFirewallStatus(id, refresh, signal).catch(readFailure);
      if (signal.aborted) return;
      const policy =
        status.state === "available" && readRules
          ? await readPolicy(id, refresh, signal, withDestinations, containerView)
          : undefined;
      if (!signal.aborted) setSnapshot({ status, policy, readAt: new Date() });
    }
    void read();
    return () => controller.abort();
  }, [id, revision, readRules, withDestinations, containerView]);

  useEffect(() => {
    if (!containerView || snapshot?.policy?.state !== "available") return;
    const age = Date.now() - snapshot.readAt.getTime();
    const expiry = setTimeout(
      () => {
        setSnapshot(undefined);
        setStale(true);
      },
      Math.max(CONTAINER_POLICY_AGE_MS - age, 0)
    );
    return () => clearTimeout(expiry);
  }, [containerView, snapshot]);

  function reload(destinations: boolean) {
    setSnapshot(undefined);
    setStale(false);
    setRequest((previous) => ({
      revision: previous.revision + 1,
      withDestinations: destinations,
    }));
  }

  return {
    snapshot,
    stale,
    withDestinations,
    refresh: () => reload(withDestinations),
    toggleDestinations: () => reload(!withDestinations),
  };
}

function FirewallDetailsSummary({ snapshot, stale }: { snapshot?: Snapshot; stale: boolean }) {
  if (stale)
    return (
      <Notice>Container firewall policy is stale. Refresh to check the current binding.</Notice>
    );
  const { status, policy } = snapshot ?? {};
  const banner = !status
    ? "Reading live firewall status and policy…"
    : status.state !== "available"
      ? MESSAGES[status.state]
      : policy && policy.state !== "available"
        ? MESSAGES[policy.state]
        : undefined;
  return (
    <>
      {status?.state === "available" && snapshot && policy?.state !== "offline" && (
        <StatusReading status={status.status} readAt={snapshot.readAt} />
      )}
      {banner && <Notice>{banner}</Notice>}
    </>
  );
}

function DestinationToggle({
  requested,
  available,
  disabled,
  toggle,
}: {
  requested: boolean;
  available: boolean;
  disabled: boolean;
  toggle: () => void;
}) {
  return (
    <Button
      small
      aria-pressed={requested}
      disabled={disabled || (!requested && !available)}
      onClick={toggle}
    >
      {requested ? "Hide Destination Details" : "Show Destination Details"}
    </Button>
  );
}

function LiveFirewall({
  device,
  access,
  closeContainers,
  canPreview = false,
}: {
  device: DeviceDto;
  access: NonNullable<DeviceDto["palladium"]>;
  closeContainers?: () => void;
  canPreview?: boolean;
}) {
  const visible = usePageVisibility();
  const { id } = device;
  const { policy: readRules, activity: readActivity } = access;
  const containerView = !!closeContainers;
  const { snapshot, stale, refresh, withDestinations, toggleDestinations } = useLiveFirewall(
    id,
    readRules,
    containerView
  );

  const status = snapshot?.status;
  const policy = snapshot?.policy;
  const offline = status?.state === "offline" || policy?.state === "offline";
  return (
    <div className="space-y-4">
      <Card
        title={containerView ? "Container Firewall" : "Firewall"}
        actions={
          <>
            {closeContainers && (
              <Button small onClick={closeContainers}>
                Hide Container Firewall
              </Button>
            )}
            {containerView && access.policyDestinations && (
              <DestinationToggle
                requested={withDestinations}
                available={policy?.state === "available"}
                disabled={!snapshot || offline}
                toggle={toggleDestinations}
              />
            )}
            {!containerView && !offline && <PalladiumLink device={device} />}
            <Button small disabled={(!snapshot && !stale) || offline} onClick={refresh}>
              <LuRefreshCw aria-hidden />
              Refresh
            </Button>
          </>
        }
      >
        <FirewallDetailsSummary snapshot={snapshot} stale={stale} />
      </Card>
      {containerView ? (
        <ContainerFirewallPolicy
          policy={status?.state === "available" ? policy : status}
          showDestinations={withDestinations}
          activityDeviceId={readActivity ? id : undefined}
        />
      ) : (
        <>
          {policy?.state === "available" && (
            <Rules
              key={JSON.stringify([canPreview, policy.policy.revisions])}
              policy={policy.policy}
              id={id}
              canPreview={canPreview}
              visible={visible}
              onReload={refresh}
            />
          )}
          {readActivity && status?.state === "available" && !offline && (
            <FirewallActivity id={id} />
          )}
        </>
      )}
    </div>
  );
}

function subscribeOnline(changed: () => void) {
  window.addEventListener("online", changed);
  window.addEventListener("offline", changed);
  return () => {
    window.removeEventListener("online", changed);
    window.removeEventListener("offline", changed);
  };
}

const browserOnline = () => navigator.onLine;

export function FirewallTab({
  device,
  canPreviewFirewall = false,
}: {
  device: DeviceDto;
  canPreviewFirewall?: boolean;
}) {
  const { id } = useUser();
  const access = device.palladium;
  const online = useSyncExternalStore(subscribeOnline, browserOnline);
  if (!access) return null;
  return device.online && online ? (
    <LiveFirewall
      key={JSON.stringify([
        id,
        device.id,
        device.ownerId,
        access.policy,
        access.activity,
        access.policyDestinations,
      ])}
      device={device}
      access={access}
      canPreview={device.firewallPreview === true && canPreviewFirewall}
    />
  ) : (
    <OfflineFirewall title="Firewall" connected={online} />
  );
}

function OfflineFirewall({ title, connected = true }: { title: string; connected?: boolean }) {
  return (
    <Card title={title}>
      <Notice>
        {connected ? MESSAGES.offline : "You’re offline. Reconnect to load the firewall."}
      </Notice>
    </Card>
  );
}

export function ContainerFirewall({ device }: { device: DeviceDto }) {
  const { id } = useUser();
  const [open, setOpen] = useState(false);
  const access = device.palladium;
  if (!access?.policy) return null;
  if (!device.online) return <OfflineFirewall title="Container Firewall" />;

  return open ? (
    <LiveFirewall
      key={`${id}:${device.id}:${access.policy}:${access.activity}:${access.policyDestinations}`}
      device={device}
      access={access}
      closeContainers={() => setOpen(false)}
    />
  ) : (
    <Card
      title="Container Firewall"
      actions={
        <Button small onClick={() => setOpen(true)}>
          View Container Firewall
        </Button>
      }
    >
      <p className="px-4 pb-4 text-sm text-muted">Check saved and active rules for a container.</p>
    </Card>
  );
}

const SUMMARY_TTL_MS = 30_000;

function LiveFirewallSummary({ id }: { id: string }) {
  const [revision, setRevision] = useState(0);
  const [reading, setReading] = useState<
    (FirewallStatusDto & { readAt: Date }) | { state: "expired" }
  >();

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    let expiry: number | undefined;
    async function read() {
      const status = await fetchFirewallStatus(id, revision > 0, signal).catch(readFailure);
      if (signal.aborted) return;
      setReading({ ...status, readAt: new Date() });
      if (status.state === "available") {
        expiry = window.setTimeout(() => setReading({ state: "expired" }), SUMMARY_TTL_MS);
      }
    }
    void read();
    return () => {
      controller.abort();
      window.clearTimeout(expiry);
    };
  }, [id, revision]);

  return (
    <Card
      title="Firewall"
      className="mb-4"
      actions={
        <>
          <Button
            small
            disabled={!reading}
            onClick={() => {
              setReading(undefined);
              setRevision((value) => value + 1);
            }}
          >
            <LuRefreshCw aria-hidden />
            Refresh
          </Button>
          <ButtonLink small to={devicePath(id, "firewall")}>
            Open Firewall
          </ButtonLink>
        </>
      }
    >
      {reading?.state === "available" ? (
        <StatusReading status={reading.status} readAt={reading.readAt} />
      ) : (
        <Notice>
          {!reading
            ? "Reading live firewall status…"
            : reading.state === "expired"
              ? "Firewall status expired. Refresh to check the device."
              : MESSAGES[reading.state]}
        </Notice>
      )}
    </Card>
  );
}

export function FirewallSummary({ device }: { device: DeviceDto }) {
  const { id } = useUser();
  const visible = usePageVisibility();
  if (!visible) return null;
  if (!device.online) {
    return (
      <Card
        title="Firewall"
        className="mb-4"
        actions={
          <ButtonLink small to={devicePath(device.id, "firewall")}>
            Open Firewall
          </ButtonLink>
        }
      >
        <Notice>{MESSAGES.offline}</Notice>
      </Card>
    );
  }
  return <LiveFirewallSummary key={`${id}:${device.id}`} id={device.id} />;
}
