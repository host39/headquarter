import type { FirewallPolicyDto } from "@headquarter/contracts";
import type { ActivityContainer } from "@web/api/firewallActivity";
import { type PreviewTarget, previewTarget, type RuleMode } from "@web/api/firewallPreview";
import { Button } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { FirewallActivity } from "@web/components/Device/FirewallActivity";
import { FirewallRulePreview } from "@web/components/Device/FirewallRulePreview";
import { Select } from "@web/components/Form/Controls";
import { reveal } from "@web/lib/reveal";
import { useCallback, useState } from "react";

type Policy = Extract<FirewallPolicyDto, { state: "available" }>["policy"];
type Workload = Policy["workloads"][number];
type Rule = Policy["rules"][number];
type Binding = { stableKey: string; incarnation: string; key: string };
type InvalidBinding = "changed" | "unverified";
type Selection = Binding & { invalid?: InvalidBinding };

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

function stableKey({ target, runtime, instance, ownerUid }: Workload) {
  if (!target.id.trim() || !runtime || !instance?.trim() || ownerUid === null) return undefined;
  return JSON.stringify([target.id, runtime, instance, ownerUid]);
}

function activityBinding(workload: Workload): ActivityContainer | undefined {
  const { target, runtime, instance, ownerUid, incarnation } = workload;
  if (!runtime || !instance || ownerUid === null || !incarnation) return undefined;
  return { targetId: target.id, runtime, instance, ownerUid, incarnation };
}

function indexBy<Item>(items: Item[], keyFor: (item: Item) => string | undefined) {
  const index = new Map<string, Item | null>();
  for (const item of items) {
    const key = keyFor(item);
    if (key !== undefined) index.set(key, index.has(key) ? null : item);
  }
  return index;
}

function verifiedContainers(workloads: Workload[], rules: Rule[]) {
  const workloadsById = indexBy(workloads, (workload) => workload.target.id);
  const rulesById = indexBy(rules, (rule) => rule.target.id);
  return workloads.flatMap((workload) => {
    const { target, incarnation } = workload;
    const stable = stableKey(workload);
    const rule = rulesById.get(target.id);
    if (
      !stable ||
      !incarnation?.trim() ||
      workload.coverage !== "unsupported" ||
      workload.reason !== "firstPacketUnverified" ||
      workloadsById.get(target.id) !== workload ||
      rule === null
    ) {
      return [];
    }
    const binding = { stableKey: stable, incarnation, key: JSON.stringify([stable, incarnation]) };
    return [{ binding, workload, rule }];
  });
}

function DestinationDetails({ rule, visible }: { rule?: Rule; visible: boolean }) {
  if (!visible)
    return <p className="text-muted">Destination details are redacted in this policy view.</p>;
  const destinations = rule?.destinations;
  if (!destinations)
    return <p className="text-muted">No destination rules were reported for this container.</p>;
  const { savedSites, effectiveSites, savedNetworks, savedSkipExit } = destinations;
  const facts = [
    ["Saved sites", savedSites?.join(", ") || (savedSites ? "None" : "Unavailable")],
    ["Effective sites", effectiveSites?.join(", ") || (effectiveSites ? "None" : "Unavailable")],
    ["Saved Wi-Fi", savedNetworks ? (savedNetworks.wifi ? "Enabled" : "Disabled") : "Unavailable"],
    [
      "Saved mobile",
      savedNetworks ? (savedNetworks.mobile ? "Enabled" : "Disabled") : "Unavailable",
    ],
    [
      "Saved skip exit",
      savedSkipExit === null ? "Unavailable" : savedSkipExit ? "Enabled" : "Disabled",
    ],
  ];
  return (
    <dl className="grid gap-3 md:grid-cols-2">
      {facts.map(([label, value]) => (
        <div className="min-w-0" key={label}>
          <dt className="text-muted">{label}</dt>
          <dd className="break-all font-medium">{String(reveal(value))}</dd>
        </div>
      ))}
    </dl>
  );
}

function ContainerPolicyDetails({
  workload,
  rule,
  withDestinations,
}: {
  workload: Workload;
  rule?: Rule;
  withDestinations: boolean;
}) {
  const coverage = rule?.coverage ?? workload.coverage;
  const reason = rule?.reason ?? workload.reason;
  const facts = [
    ["Saved mode", rule?.savedMode ? MODES[rule.savedMode] : "No rule"],
    ["Effective mode", rule?.effectiveMode ? MODES[rule.effectiveMode] : "No rule"],
    ["Coverage", coverage ? COVERAGE[coverage] : "Unavailable"],
    ["Reason", reason ? REASONS[reason] : "None reported"],
    ["Policy status", rule?.pending ? "Pending" : "No pending changes"],
  ];
  return (
    <>
      <p className="break-all text-muted">
        Container ID <span className="font-mono text-fg">{String(reveal(workload.target.id))}</span>
      </p>
      <dl className="grid grid-cols-2 gap-3 md:grid-cols-5">
        {facts.map(([label, value]) => (
          <div className="min-w-0" key={label}>
            <dt className="text-muted">{label}</dt>
            <dd className="font-medium">{value}</dd>
          </div>
        ))}
      </dl>
      <DestinationDetails rule={rule} visible={withDestinations} />
    </>
  );
}

function invalidBinding(selection: Selection, inventory: Workload[]): InvalidBinding {
  return inventory.some(
    (workload) =>
      stableKey(workload) === selection.stableKey && workload.incarnation !== selection.incarnation
  )
    ? "changed"
    : "unverified";
}

function bindingNotice(
  invalid: InvalidBinding | undefined,
  hasInventory: boolean,
  choices: number
) {
  if (invalid === "changed") {
    return "The selected container incarnation changed or is no longer verified. Select a container again.";
  }
  if (invalid === "unverified") {
    return "The selected container is no longer verified. Select a container again.";
  }
  if (!hasInventory) return "Container firewall policy is unavailable.";
  if (!choices) return "No verified containers are available.";
  return undefined;
}

function ContainerHistory({
  id,
  workload,
  bindingKey,
}: {
  id?: string;
  workload?: Workload;
  bindingKey?: string;
}) {
  if (!id || !workload) return null;
  const container = activityBinding(workload);
  return container ? <FirewallActivity id={id} container={container} key={bindingKey} /> : null;
}

type PreviewAccess = { deviceId: string; enabled: boolean; onReload: () => void };

function ContainerRulePreview({
  access,
  target,
  name,
  mode,
}: {
  access: PreviewAccess;
  target: PreviewTarget;
  name: string;
  mode: RuleMode;
}) {
  const [open, setOpen] = useState(false);
  const [needsReload, setNeedsReload] = useState(false);
  const close = useCallback(() => setOpen(false), []);
  return (
    <>
      <Button
        small
        disabled={needsReload}
        aria-label={`Preview Rule for ${name}`}
        onClick={() => setOpen(true)}
      >
        Preview Rule
      </Button>
      {open && (
        <FirewallRulePreview
          deviceId={access.deviceId}
          target={target}
          name={name}
          mode={mode}
          onClose={close}
          onReload={access.onReload}
          onConflict={() => setNeedsReload(true)}
        />
      )}
    </>
  );
}

function SelectedContainerPolicy({
  selected,
  snapshot,
  showDestinations,
  preview,
}: {
  selected: ReturnType<typeof verifiedContainers>[number];
  snapshot: Policy;
  showDestinations: boolean;
  preview: PreviewAccess;
}) {
  const { workload, rule, binding } = selected;
  const target = previewTarget(snapshot.revisions.rulesRevision, workload.target, workload);
  return (
    <>
      <ContainerPolicyDetails
        workload={workload}
        rule={rule}
        withDestinations={showDestinations && snapshot.withDestinations === true}
      />
      {preview.enabled && target && (
        <ContainerRulePreview
          key={JSON.stringify([binding.key, snapshot.revisions])}
          access={preview}
          target={target}
          name={String(reveal(workload.displayName || target.target.id))}
          mode={rule?.savedMode ?? rule?.effectiveMode ?? "allow"}
        />
      )}
    </>
  );
}

export function ContainerFirewallPolicy({
  policy,
  showDestinations,
  activityDeviceId,
  preview,
}: {
  policy: FirewallPolicyDto | undefined;
  showDestinations: boolean;
  activityDeviceId?: string;
  preview: PreviewAccess;
}) {
  const [selection, setSelection] = useState<Selection>();
  if (policy?.state !== "available") {
    if (policy && selection && !selection.invalid) {
      setSelection({ ...selection, invalid: "unverified" });
    }
    return null;
  }

  const snapshot = policy.policy;
  const inventoryRevision = snapshot.revisions.inventoryRevision?.trim();
  const inventory = inventoryRevision
    ? snapshot.workloads.filter(({ target }) => target.kind === "container")
    : [];
  const containers = verifiedContainers(
    inventory,
    snapshot.rules.filter(({ target }) => target.kind === "container")
  );
  const candidate = containers.find(({ binding }) => binding.key === selection?.key);
  const invalid =
    selection?.invalid ??
    (selection && !candidate ? invalidBinding(selection, inventory) : undefined);
  if (selection && invalid && !selection.invalid) {
    // A replacement or lost verification requires a new explicit selection.
    setSelection({ ...selection, invalid });
  }
  const selected = invalid ? undefined : candidate;
  const notice = bindingNotice(invalid, !!inventoryRevision, containers.length);

  const options: [string, string][] = containers.map(({ binding, workload }) => [
    binding.key,
    String(
      reveal(
        `${workload.displayName || workload.target.id} (${workload.runtime}, ${workload.instance}, UID ${workload.ownerUid}, ${workload.target.id})`
      )
    ),
  ]);
  return (
    <>
      <Card title="Container Firewall Policy">
        <div className="space-y-3 px-4 py-3 text-sm">
          <div className="max-w-lg">
            <Select
              label="Container"
              value={selected?.binding.key ?? ""}
              options={[["", "Select a container"], ...options]}
              disabled={containers.length === 0}
              onChange={(key) => {
                const container = containers.find(({ binding }) => binding.key === key);
                setSelection(container?.binding);
              }}
            />
          </div>
          {notice && (
            <p className="text-muted" role="status">
              {notice}
            </p>
          )}
          {selected && (
            <SelectedContainerPolicy
              selected={selected}
              snapshot={snapshot}
              showDestinations={showDestinations}
              preview={preview}
            />
          )}
        </div>
      </Card>
      <ContainerHistory
        id={activityDeviceId}
        workload={selected?.workload}
        bindingKey={selected?.binding.key}
      />
    </>
  );
}
