import type { DeviceDto } from "@headquarter/contracts";
import { describe } from "@web/api/client";
import { actOnDevice, createToken, deleteDevice, updateDevice } from "@web/api/devices";
import { Button } from "@web/components/Button/Button";
import { useSendChange } from "@web/components/Device/ChangeDialog";
import { TokenDialog } from "@web/components/Device/EnrollDialog";
import { Confirm } from "@web/components/Dialog/Confirm";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Field, Select, Setting, Switch } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { Menu, type MenuItem } from "@web/components/Menu/Menu";
import { useOpen } from "@web/components/Shell/ShellContext";
import { usePeople, usePersonName } from "@web/hooks/data";
import { useChange } from "@web/hooks/useChange";
import { type FC, useState } from "react";
import {
  LuArrowUp,
  LuBan,
  LuKeyRound,
  LuPencil,
  LuRefreshCw,
  LuReplace,
  LuTrash2,
} from "react-icons/lu";

type Asking = "edit" | "rotate" | "replace" | "revoke" | "delete";

/** What administrators can do with a device. */
export const DeviceMenu: FC<{ device: DeviceDto }> = ({ device }) => {
  const open = useOpen();
  const [asking, setAsking] = useState<Asking>();
  const act = useChange(
    (action: "rotate-key" | "revoke") => actOnDevice(device.id, action),
    ["devices", "activity"],
    { quiet: true }
  );
  const remove = useChange(deleteDevice, ["devices", "activity"], { quiet: true });
  const replace = useChange(createToken, ["tokens", "activity"], { quiet: true });
  const send = useSendChange();
  const close = () => setAsking(undefined);

  const replaceItem: MenuItem = {
    label: "Replace Device",
    icon: <LuReplace aria-hidden />,
    action: () => setAsking("replace"),
  };
  const active: MenuItem[] = [
    { label: "Edit Device", icon: <LuPencil aria-hidden />, action: () => setAsking("edit") },
    {
      label: "Update Agent",
      icon: <LuArrowUp aria-hidden />,
      action: () => open({ what: "change", kind: "agent.update", deviceId: device.id }),
    },
    ...(device.platform === "openwrt"
      ? [
          {
            label: "Refresh Tailnet",
            icon: <LuRefreshCw aria-hidden />,
            action: () =>
              send.mutate({
                deviceIds: [device.id],
                capability: "tailnet.refresh",
                arguments: {},
              }),
          },
        ]
      : []),
    { label: "Change Key", icon: <LuKeyRound aria-hidden />, action: () => setAsking("rotate") },
    replaceItem,
    {
      label: "Revoke Device",
      icon: <LuBan aria-hidden />,
      action: () => setAsking("revoke"),
      apart: true,
      danger: true,
    },
  ];
  const archived: MenuItem[] = [
    ...(device.state === "revoked" ? [replaceItem] : []),
    {
      label: "Delete Device",
      icon: <LuTrash2 aria-hidden />,
      action: () => setAsking("delete"),
      danger: true,
    },
  ];
  if (device.state === "pending") return null;
  return (
    <>
      <Menu
        label={`Actions For ${device.name}`}
        items={device.state === "active" ? active : archived}
        className="icon-button border border-line bg-surface md:size-9"
      />
      {asking === "edit" && <EditDialog device={device} onClose={close} />}
      {asking === "rotate" && (
        <Confirm
          title="Change Key"
          action="Change Key"
          onClose={close}
          onConfirm={() => act.mutateAsync("rotate-key")}
        >
          {device.name} makes a new key the next time it connects.
        </Confirm>
      )}
      {asking === "revoke" && (
        <Confirm
          title={`Revoke ${device.name}`}
          action="Revoke"
          onClose={close}
          onConfirm={() => act.mutateAsync("revoke")}
        >
          The device can no longer connect and moves to Archived. It needs a new token to come back.
        </Confirm>
      )}
      {asking === "delete" && (
        <Confirm
          title={`Delete ${device.name}`}
          action="Delete"
          onClose={close}
          onConfirm={() => remove.mutateAsync(device.id)}
        >
          Its history and logs are deleted too. This cannot be undone.
        </Confirm>
      )}
      {asking === "replace" &&
        (replace.data ? (
          <TokenDialog
            token={replace.data.token}
            name={device.name}
            platform={device.platform}
            onClose={close}
          />
        ) : (
          <Confirm
            title={`Replace ${device.name}`}
            action="Create Token"
            onClose={() => {
              // The dialog closes itself when it is done, and the token takes its place.
              if (!replace.isPending && !replace.isSuccess) close();
            }}
            onConfirm={() => replace.mutateAsync({ replaces: device.id, expiry: "1h" })}
          >
            The next device that enrolls with this token takes over the name, owner and history of{" "}
            {device.name}, once you approve it. The old one can no longer connect.
          </Confirm>
        ))}
    </>
  );
};

const EditDialog: FC<{ device: DeviceDto; onClose: () => void }> = ({ device, onClose }) => {
  const people = usePeople().data ?? [];
  const personName = usePersonName();
  const [name, setName] = useState(device.name);
  const [ownerId, setOwnerId] = useState(device.ownerId ?? "");
  const [readOnly, setReadOnly] = useState(device.readOnly);
  const save = useChange(
    () =>
      updateDevice(device.id, {
        ...(name !== device.name && { name }),
        ...(ownerId !== (device.ownerId ?? "") && { ownerId }),
        ...(readOnly !== device.readOnly && { readOnly }),
      }),
    ["devices", "activity"],
    { quiet: true }
  );
  const owners: [string, string][] = people.map(({ id }) => [id, personName(id)]);
  return (
    <Dialog
      title="Edit Device"
      onClose={onClose}
      onSubmit={() => save.mutate(undefined, { onSuccess: onClose })}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={save.isPending}>
            Save Changes
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <Field
          label="Device Name"
          value={name}
          required
          maxLength={100}
          onChange={(event) => setName(event.currentTarget.value)}
        />
        <Select
          label="Owner"
          value={ownerId}
          options={device.ownerId ? owners : [["", "Nobody"], ...owners]}
          onChange={setOwnerId}
        />
        <Setting
          name="Read Only"
          note="Headquarter can view but not change this device. A device enrolled this way also refuses changes until `headquarter-agent allow-changes` runs on it."
        >
          <Switch label="Read Only" checked={readOnly} onChange={setReadOnly} />
        </Setting>
        <Problem text={save.error && describe(save.error)} />
      </div>
    </Dialog>
  );
};
