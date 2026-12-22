import type { DeviceDto } from "@headquarter/contracts";
import { describe } from "@web/api/client";
import { sendChange } from "@web/api/devices";
import { Button } from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Field, Select } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { notify } from "@web/components/Shell/Notices";
import type { ChangeKind } from "@web/components/Shell/ShellContext";
import { useDevices, useReleases } from "@web/hooks/data";
import { useChange } from "@web/hooks/useChange";
import { OUTCOMES, reasonText } from "@web/lib/activity";
import { type FC, useState } from "react";

const KINDS: Record<ChangeKind, string> = {
  "hosts.entries": "Host Entry",
  "dns.servers": "DNS Servers",
  "routes.static": "Static Route",
  "agent.update": "Agent Update",
};

const TITLES: Record<ChangeKind, string> = {
  "hosts.entries": "Add Host Entry",
  "dns.servers": "Change DNS Servers",
  "routes.static": "Add Static Route",
  "agent.update": "Update Agent",
};

/** Sends a change, says what became of it, and loads what it touches again. */
export function useSendChange() {
  return useChange(
    async (change: Parameters<typeof sendChange>[0]) => {
      const sent = await sendChange(change);
      for (const { state, reason } of sent) {
        notify([OUTCOMES[state], reasonText(reason)].filter(Boolean).join(": "));
      }
    },
    ["devices", "activity", "commands"],
    { quiet: true }
  );
}

const canTake = (device: DeviceDto, kind: ChangeKind) =>
  device.state === "active" && (kind === "agent.update" || device.platform === "openwrt");

type Input = Record<string, string>;

const ARGUMENTS: Record<ChangeKind, (input: Input) => unknown> = {
  "hosts.entries": ({ name, address }) => ({ op: "put", name, address }),
  "dns.servers": ({ servers = "" }) => ({ servers: servers.split(/[\s,]+/).filter(Boolean) }),
  "routes.static": ({ target, gateway, interface: name }) => ({
    op: "put",
    target,
    gateway,
    ...(name && { interface: name }),
  }),
  "agent.update": ({ version }) => ({ version }),
};

/** What to type for each kind: its name, label and an example. */
const TEXTS: Record<ChangeKind, [name: string, label: string, example: string][]> = {
  "hosts.entries": [
    ["name", "Hostname", "nas.lab.home"],
    ["address", "Address", "10.0.0.2"],
  ],
  "dns.servers": [["servers", "Servers (None Clears Them)", "10.0.0.1, 10.0.0.2"]],
  "routes.static": [
    ["target", "Target", "10.40.0.0/24"],
    ["gateway", "Gateway", "10.0.0.2"],
    ["interface", "Interface (Optional)", "lan"],
  ],
  "agent.update": [],
};

const OPTIONAL = ["servers", "interface"];

type ChangeDialogProps = { kind?: ChangeKind; deviceId?: string; onClose: () => void };

/** A new change for one device. Without a `kind` the person chooses what to change. */
export const ChangeDialog: FC<ChangeDialogProps> = ({ kind: given, deviceId, onClose }) => {
  const [kind, setKind] = useState<ChangeKind>(given ?? "hosts.entries");
  const [target, setTarget] = useState(deviceId);
  const [input, setInput] = useState<Input>({});
  const devices = useDevices().data?.filter((device) => canTake(device, kind)) ?? [];
  const releases = useReleases().data ?? [];
  const send = useSendChange();
  const device = devices.find(({ id }) => id === target) ?? devices[0];

  const version = input.version ?? releases[0]?.version ?? "";
  const set = (name: string, value: string) => setInput((now) => ({ ...now, [name]: value }));

  const submit = () => {
    if (!device) return;
    const typed = Object.fromEntries(
      Object.entries(input).map(([name, value]) => [name, value.trim()])
    );
    send.mutate(
      {
        deviceIds: [device.id],
        capability: kind,
        arguments: ARGUMENTS[kind]({ ...typed, version }),
      },
      { onSuccess: onClose }
    );
  };
  const nothing = !device || (kind === "agent.update" && !version);

  return (
    <Dialog
      title={given ? TITLES[given] : "New Change"}
      onClose={onClose}
      onSubmit={submit}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={send.isPending || nothing}>
            {device ? `Send To ${device.name}` : "Send"}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {!given && (
          <Select
            label="Change"
            value={kind}
            options={Object.entries(KINDS) as [ChangeKind, string][]}
            onChange={setKind}
          />
        )}
        <div className="grid gap-4 md:grid-cols-2">
          {TEXTS[kind].map(([name, label, example]) => (
            <Field
              key={name}
              label={label}
              placeholder={example}
              required={!OPTIONAL.includes(name)}
              autoCapitalize="none"
              spellCheck={false}
              value={input[name] ?? ""}
              onChange={(event) => set(name, event.currentTarget.value)}
            />
          ))}
          {kind === "agent.update" && releases.length > 0 && (
            <Select
              label="Version"
              value={version}
              options={releases.map((release) => [release.version, release.version])}
              onChange={(next) => set("version", next)}
            />
          )}
        </div>
        {kind === "agent.update" && releases.length === 0 && (
          <p className="text-muted">There is no agent release on this hub yet.</p>
        )}
        {device ? (
          <Select
            label="Send To"
            value={device.id}
            options={devices.map(({ id, name }) => [id, name])}
            onChange={setTarget}
          />
        ) : (
          <p className="text-muted">There is no device that takes this change.</p>
        )}
        <Problem text={send.error && describe(send.error)} />
      </div>
    </Dialog>
  );
};
