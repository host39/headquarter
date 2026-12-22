import type { DevicePlatform, TokenExpiry } from "@headquarter/contracts";
import { describe } from "@web/api/client";
import { createToken } from "@web/api/devices";
import { useUser } from "@web/auth/session";
import { Button } from "@web/components/Button/Button";
import { QrCode } from "@web/components/Device/QrCode";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Field, Segmented, Select, Setting, Switch } from "@web/components/Form/Controls";
import { CopyText } from "@web/components/Form/CopyText";
import { Problem } from "@web/components/Form/Problem";
import { usePeople, usePersonName } from "@web/hooks/data";
import { useChange } from "@web/hooks/useChange";
import { PHONE_GUIDE, PLATFORMS } from "@web/lib/devices";
import { phoneCode } from "@web/lib/phone";
import { type FC, useState } from "react";

const EXPIRIES: [TokenExpiry, string][] = [
  ["1h", "In 1 Hour"],
  ["24h", "In 24 Hours"],
  ["7d", "In 7 Days"],
];

const GUIDES: Record<DevicePlatform, { command: string; guide: string }> = {
  linux: {
    command: "sudo -u headquarter-agent headquarter-agent enroll",
    guide: "https://github.com/host39/headquarter/blob/main/apps/agent/README.md#linux-packages",
  },
  openwrt: {
    command: "headquarter-agent enroll",
    guide: "https://github.com/host39/headquarter/blob/main/apps/agent/README.md#openwrt",
  },
  android: {
    command: "",
    guide: PHONE_GUIDE,
  },
};

type TokenDialogProps = {
  token: string;
  name: string;
  platform: DevicePlatform;
  onClose: () => void;
};

/** A new token, which is shown only now, and where to use it. */
export const TokenDialog: FC<TokenDialogProps> = ({ token, name, platform, onClose }) => {
  const { command, guide } = GUIDES[platform];
  return (
    <Dialog
      title={`Token For ${name}`}
      onClose={onClose}
      footer={
        <>
          <a href={guide} target="_blank" rel="noreferrer" className="text-link my-auto mr-auto">
            Install The Agent
          </a>
          <Button variant="primary" onClick={onClose}>
            Done
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <CopyText label="Token (Shown Once)" text={token} />
        {platform === "android" && (
          <div className="flex flex-col items-center gap-3">
            <QrCode label="Enrollment Code" text={phoneCode(window.location.origin, token)} />
            <p className="text-[13px] text-muted">
              Scan the code with the phone's camera, or type the hub address and this token into the
              Headquarter app on the phone.
            </p>
          </div>
        )}
        {command && (
          <>
            <CopyText label="Command" text={command} />
            <p className="text-[13px] text-muted">
              Run the command on the device, paste the token, then press Enter and Ctrl D.
            </p>
          </>
        )}
      </div>
    </Dialog>
  );
};

export const EnrollDialog: FC<{ onClose: () => void }> = ({ onClose }) => {
  const user = useUser();
  const people = usePeople();
  const personName = usePersonName();
  const [name, setName] = useState("");
  const [platform, setPlatform] = useState<DevicePlatform>("linux");
  const [ownerId, setOwnerId] = useState(user.id);
  const [expiry, setExpiry] = useState<TokenExpiry>("1h");
  const [readOnly, setReadOnly] = useState(true);
  const [requireApproval, setRequireApproval] = useState(true);
  const create = useChange(createToken, ["tokens", "activity"], { quiet: true });

  if (create.data) {
    return (
      <TokenDialog token={create.data.token} name={name} platform={platform} onClose={onClose} />
    );
  }
  return (
    <Dialog
      title="Enroll Device"
      onClose={onClose}
      onSubmit={() => create.mutate({ name, platform, ownerId, expiry, readOnly, requireApproval })}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={create.isPending}>
            Create Token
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
        <div className="flex flex-col items-start gap-1.5">
          <span className="field-label">Device Type</span>
          <Segmented
            label="Device Type"
            value={platform}
            options={PLATFORMS}
            onChange={setPlatform}
          />
        </div>
        <div className="grid gap-4 md:grid-cols-2">
          <Select
            label="Owner"
            value={ownerId}
            options={(people.data ?? [user]).map(({ id }) => [id, personName(id)])}
            onChange={setOwnerId}
          />
          <Select label="Token Expires" value={expiry} options={EXPIRIES} onChange={setExpiry} />
        </div>
        <div className="border-t border-divider">
          <Setting name="Read Only" note="Headquarter can view but not change this device.">
            <Switch label="Read Only" checked={readOnly} onChange={setReadOnly} />
          </Setting>
          <Setting
            name="Require Approval"
            note="An administrator approves the device after it connects."
          >
            <Switch
              label="Require Approval"
              checked={requireApproval}
              onChange={setRequireApproval}
            />
          </Setting>
        </div>
        <Problem text={create.error && describe(create.error)} />
      </div>
    </Dialog>
  );
};
