import type {
  DeviceDto,
  FieldCategory,
  HistoryChoice,
  SharingCapabilityDto,
  SharingDto,
  SharingFieldDto,
  TelemetryDto,
  UpdateSharingRequest,
} from "@headquarter/contracts";
import { Button } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { Segmented, Select, Setting, Switch } from "@web/components/Form/Controls";
import { notify } from "@web/components/Shell/Notices";
import { Loaded } from "@web/components/Suspense/Loaded";
import { DataTable } from "@web/components/Table/DataTable";
import { useSaveSharing, useSharing } from "@web/hooks/useSharing";
import { CAPABILITIES } from "@web/lib/activity";
import { PLATFORMS } from "@web/lib/devices";
import { field, fieldName, missing, valueText } from "@web/lib/fields";
import { duration } from "@web/lib/time";
import { type FC, useState } from "react";

const HISTORY: [HistoryChoice, string][] = [
  ["latest", "Latest Only"],
  ["7d", "Keep 7 Days"],
  ["30d", "Keep 30 Days"],
  ["90d", "Keep 90 Days"],
];

const CATEGORIES: Record<FieldCategory, string> = {
  device: "Device",
  health: "Health",
  network: "Network",
  apps: "Apps",
  containers: "Containers",
  services: "Services",
  router: "Router",
  logs: "Logs",
};

const INTERVALS: Record<string, string> = {
  60: "1 Min",
  900: "15 Min",
  3600: "60 Min",
  21600: "6 Hours",
};

const NOTES: Record<string, string> = {
  "agent.update": "Install signed agent updates.",
  "dns.servers": "Set the DNS servers of the router.",
  "hosts.entries": "Add and remove names the router answers.",
  "routes.static": "Add and remove static routes.",
  "tailnet.refresh": "Load the names of the tailnet again.",
};

type PermissionsProps = { device: DeviceDto; report: TelemetryDto | undefined };

export const PermissionsTab: FC<PermissionsProps> = ({ device, report }) => {
  const sharing = useSharing(device.id);
  return (
    <Loaded of={sharing}>
      {sharing.data && <Permissions device={device} report={report} sharing={sharing.data} />}
    </Loaded>
  );
};

function capabilityNote(capability: SharingCapabilityDto, sharing: SharingDto, device: DeviceDto) {
  if (!capability.supported) return `Not supported on ${PLATFORMS[device.platform]}.`;
  if (sharing.readOnly) return "The device is read only.";
  if (!capability.allowedOnDevice) return "Off in the configuration on the device.";
  return NOTES[capability.id];
}

type FormProps = PermissionsProps & { sharing: SharingDto };

/** What the owner shares and allows. Everyone else reads it. */
const Permissions: FC<FormProps> = ({ device, report, sharing }) => {
  const [changes, setChanges] = useState<UpdateSharingRequest>({});
  const save = useSaveSharing(device.id);
  const { editable } = sharing;
  const interval = changes.interval ?? sharing.interval;

  const change = (next: UpdateSharingRequest) =>
    setChanges((now) => ({
      ...now,
      ...next,
      fields: {
        ...now.fields,
        ...Object.fromEntries(
          Object.entries(next.fields ?? {}).map(([id, value]) => [
            id,
            { ...now.fields?.[id], ...value },
          ])
        ),
      },
      capabilities: { ...now.capabilities, ...next.capabilities },
    }));

  const fields = sharing.fields
    .filter(({ supported, category }) => supported && category !== "logs")
    .map((entry) => ({ ...entry, ...changes.fields?.[entry.id] }));
  const shared = fields.filter((entry) => entry.shared && entry.allowedOnDevice).length;
  const latest = ({ id, shared: on, allowedOnDevice, available }: SharingFieldDto) => {
    if (!allowedOnDevice) return "Off On Device";
    if (!on) return "Opted Out";
    if (!available) return "Unavailable";
    const entry = field(report, id);
    return entry?.value != null ? valueText(id, entry.value) : missing(entry);
  };
  const toggle = (entry: SharingFieldDto) => (
    <Switch
      label={`Share ${fieldName(entry.id)}`}
      checked={entry.shared && entry.allowedOnDevice}
      disabled={!editable || !entry.allowedOnDevice}
      onChange={(on) => change({ fields: { [entry.id]: { shared: on } } })}
    />
  );
  const history = (entry: SharingFieldDto) =>
    entry.keepsHistory ? (
      <Select
        quiet
        label={`History Of ${fieldName(entry.id)}`}
        value={entry.history}
        options={HISTORY}
        disabled={!editable || !entry.shared || !entry.allowedOnDevice}
        onChange={(choice) => change({ fields: { [entry.id]: { history: choice } } })}
      />
    ) : (
      <span className="text-muted">Latest Only</span>
    );
  const dirty =
    interval !== sharing.interval ||
    changes.askBeforeChange !== undefined ||
    Object.keys(changes.fields ?? {}).length > 0 ||
    Object.keys(changes.capabilities ?? {}).length > 0;
  const submit = () =>
    save.mutate(changes, {
      // The hub's new answer is loaded by then.
      onSuccess: () => {
        setChanges({});
        notify("Permissions Saved");
      },
    });

  return (
    <>
      <div className="mb-3 flex min-h-9 flex-wrap items-center justify-between gap-3">
        <span className="text-[13px] text-muted">
          {editable
            ? "Turning a field off deletes what the hub stored of it. Administrators see the hostname and connection address of every device either way."
            : "Only the owner can change what is shared."}
        </span>
        {editable && (
          <Button variant="primary" disabled={!dirty || save.isPending} onClick={submit}>
            Save Changes
          </Button>
        )}
      </div>
      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_21.25rem]">
        <Card
          title="Shared Fields"
          actions={
            <span className="text-[13px] text-muted">
              {shared} of {fields.length} Shared
            </span>
          }
        >
          <DataTable
            rows={fields}
            rowKey={({ id }) => id}
            columns={[
              {
                label: "Field",
                cell: ({ id, category }) => (
                  <>
                    <span className="block text-sm font-medium">{fieldName(id)}</span>
                    <span className="block text-xs text-muted">{CATEGORIES[category]}</span>
                  </>
                ),
              },
              { label: "Shared", cell: toggle },
              { label: "History", className: "w-40", cell: history },
              {
                label: "Latest Value",
                className: "max-w-72 truncate",
                cell: (entry) => <span title={latest(entry)}>{latest(entry)}</span>,
              },
            ]}
            card={(entry) => (
              <>
                <div className="flex items-center gap-3">
                  <div className="min-w-0 flex-1">
                    <p className="font-medium">{fieldName(entry.id)}</p>
                    <p className="truncate text-[13px] text-muted">{latest(entry)}</p>
                  </div>
                  {toggle(entry)}
                </div>
                {entry.shared && entry.keepsHistory && <div className="mt-2">{history(entry)}</div>}
              </>
            )}
          />
        </Card>
        <div className="grid min-w-0 gap-5">
          <Card title="Changes Headquarter Can Make" padded>
            {sharing.capabilities.map((capability) => {
              const on = changes.capabilities?.[capability.id] ?? capability.on;
              const possible = capability.supported && capability.allowedOnDevice;
              const name = CAPABILITIES[capability.id] ?? capability.id;
              return (
                <Setting
                  key={capability.id}
                  name={name}
                  note={capabilityNote(capability, sharing, device)}
                >
                  <Switch
                    label={name}
                    checked={on && possible}
                    disabled={!editable || !possible}
                    onChange={(next) => change({ capabilities: { [capability.id]: next } })}
                  />
                </Setting>
              );
            })}
            <Setting
              name="Ask Me Before Each Change"
              note="Changes from others wait for the owner's approval."
            >
              <Switch
                label="Ask Me Before Each Change"
                checked={changes.askBeforeChange ?? sharing.askBeforeChange}
                disabled={!editable}
                onChange={(askBeforeChange) => change({ askBeforeChange })}
              />
            </Setting>
          </Card>
          <Card title="Reporting" padded>
            <p className="field-label mb-1.5">Report Every</p>
            <fieldset disabled={!editable} className="mb-2 disabled:opacity-60">
              <legend className="sr-only">Report Every</legend>
              <Segmented
                label="Report Every"
                value={String(interval)}
                options={
                  String(interval) in INTERVALS
                    ? INTERVALS
                    : { [interval]: duration(interval), ...INTERVALS }
                }
                onChange={(next) => change({ interval: Number(next) })}
              />
            </fieldset>
          </Card>
        </div>
      </div>
    </>
  );
};
