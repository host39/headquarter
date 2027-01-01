import type { DeviceDto, FirewallPolicyDto, FirewallStatusDto } from "@headquarter/contracts";
import { ApiError } from "@web/api/client";
import { fetchFirewallPolicy, fetchFirewallStatus } from "@web/api/firewall";
import { useUser } from "@web/auth/session";
import { Button, ButtonLink } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { FirewallActivity } from "@web/components/Device/FirewallActivity";
import { usePageVisibility } from "@web/hooks/usePageVisibility";
import { devicePath } from "@web/routes/path";
import { useEffect, useState } from "react";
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

const MODES = { allow: "Allow", block: "Block", limit: "Limit", except: "Except" };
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

async function readPolicy(id: string, refresh: boolean, signal: AbortSignal) {
  const policy = await fetchFirewallPolicy(id, refresh, signal).catch(readFailure);
  if (signal.aborted || policy.state !== "unavailable") return policy;
  // A status reply can arrive just before the Agent has opened its next poll.
  await new Promise((resolve) => setTimeout(resolve, 750));
  return signal.aborted ? policy : fetchFirewallPolicy(id, refresh, signal).catch(readFailure);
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

function Rules({ policy }: { policy: Policy }) {
  const names = new Map(
    policy.workloads.map(({ target, displayName }) => [`${target.kind}:${target.id}`, displayName])
  );
  return (
    <>
      <Card title="Target Rules" note={policy.rules.length}>
        {policy.rules.length === 0 ? (
          <Notice>No application or container rules.</Notice>
        ) : (
          <ul className="divide-y divide-line">
            {policy.rules.map(({ target, savedMode, effectiveMode, coverage, pending, reason }) => {
              const key = `${target.kind}:${target.id}`;
              return (
                <li
                  key={key}
                  className="grid gap-x-4 gap-y-2 px-4 py-3 text-sm md:grid-cols-[minmax(0,2fr)_repeat(3,minmax(0,1fr))]"
                >
                  <div className="min-w-0">
                    <p className="break-all font-medium">{names.get(key) || target.id}</p>
                    <p className="text-muted">
                      {target.kind === "container" ? "Container" : "Application"}
                    </p>
                  </div>
                  <div>
                    <span className="text-muted">Saved </span>
                    {savedMode ? MODES[savedMode] : "No rule"}
                  </div>
                  <div>
                    <span className="text-muted">Effective </span>
                    {effectiveMode ? MODES[effectiveMode] : "No rule"}
                  </div>
                  <div>
                    {COVERAGE[coverage]}
                    {pending && <p className="font-medium">Pending</p>}
                    {reason && <p className="text-muted">{REASONS[reason]}</p>}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </Card>
      {!!policy.imageRules?.length && (
        <Card title="Container Image Rules" note={policy.imageRules.length}>
          <ul className="divide-y divide-line">
            {policy.imageRules.map(({ repository, savedMode, pending }) => (
              <li key={repository} className="px-4 py-3 text-sm">
                <p className="break-all font-medium">{repository}</p>
                <span className="text-muted">Saved </span>
                {savedMode ? MODES[savedMode] : "No rule"}
                {pending && <p className="font-medium">Pending</p>}
              </li>
            ))}
          </ul>
        </Card>
      )}
    </>
  );
}

function LiveFirewall({ id }: { id: string }) {
  const [revision, setRevision] = useState(0);
  const [snapshot, setSnapshot] = useState<Snapshot>();

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function read() {
      const refresh = revision > 0;
      const status = await fetchFirewallStatus(id, refresh, signal).catch(readFailure);
      if (signal.aborted) return;
      const policy =
        status.state === "available" ? await readPolicy(id, refresh, signal) : undefined;
      if (!signal.aborted) setSnapshot({ status, policy, readAt: new Date() });
    }
    void read();
    return () => controller.abort();
  }, [id, revision]);

  const status = snapshot?.status;
  const policy = snapshot?.policy;
  const banner = !status
    ? "Reading live firewall status and policy…"
    : status.state !== "available"
      ? MESSAGES[status.state]
      : policy && policy.state !== "available"
        ? MESSAGES[policy.state]
        : undefined;
  return (
    <div className="space-y-4">
      <Card
        title="Firewall"
        actions={
          <Button
            small
            disabled={!snapshot}
            onClick={() => {
              setSnapshot(undefined);
              setRevision((value) => value + 1);
            }}
          >
            <LuRefreshCw aria-hidden />
            Refresh
          </Button>
        }
      >
        {status?.state === "available" && snapshot && policy?.state !== "offline" && (
          <StatusReading status={status.status} readAt={snapshot.readAt} />
        )}
        {banner && <Notice>{banner}</Notice>}
      </Card>
      {policy?.state === "available" && <Rules policy={policy.policy} />}
      {status?.state === "available" && policy?.state !== "offline" && <FirewallActivity id={id} />}
    </div>
  );
}

export function FirewallTab({ device }: { device: DeviceDto }) {
  const { id } = useUser();
  return device.online ? (
    <LiveFirewall key={`${id}:${device.id}`} id={device.id} />
  ) : (
    <Card title="Firewall">
      <Notice>{MESSAGES.offline}</Notice>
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
