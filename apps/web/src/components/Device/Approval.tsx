import type { DeviceDto } from "@headquarter/contracts";
import { describe } from "@web/api/client";
import { actOnDevice } from "@web/api/devices";
import { isAdministrator, useUser } from "@web/auth/session";
import { Button } from "@web/components/Button/Button";
import { Fact } from "@web/components/Card/Card";
import { Confirm } from "@web/components/Dialog/Confirm";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Problem } from "@web/components/Form/Problem";
import { usePersonName } from "@web/hooks/data";
import { useChange } from "@web/hooks/useChange";
import { PLATFORMS } from "@web/lib/devices";
import { useShortcut } from "@web/lib/shortcuts";
import { type FC, useState } from "react";

type ApprovalProps = {
  device: DeviceDto;
  /** Whether `A` and `R` answer for this device. */
  keys?: boolean;
};

/** Approve and Reject for a device that waits, after a look at its key. */
export const Approval: FC<ApprovalProps> = ({ device, keys = false }) => {
  const administrator = isAdministrator(useUser());
  const personName = usePersonName();
  const [asking, setAsking] = useState<"approve" | "reject">();
  const act = useChange(
    (action: "approve" | "reject") => actOnDevice(device.id, action),
    ["devices", "activity"],
    { quiet: true }
  );
  const close = () => setAsking(undefined);
  useShortcut("a", keys && administrator && (() => setAsking("approve")));
  useShortcut("r", keys && administrator && (() => setAsking("reject")));

  if (!administrator) return null;
  const { details } = device;
  return (
    <>
      <Button small className="max-md:flex-1" onClick={() => setAsking("reject")}>
        Reject
      </Button>
      <Button
        small
        variant="primary"
        className="max-md:flex-1"
        onClick={() => setAsking("approve")}
      >
        Approve
      </Button>
      {asking === "approve" && (
        <Dialog
          title={`Approve ${device.name}`}
          onClose={close}
          onSubmit={() => act.mutate("approve", { onSuccess: close })}
          footer={
            <>
              <Button onClick={close}>Cancel</Button>
              <Button type="submit" variant="primary" disabled={act.isPending}>
                Approve
              </Button>
            </>
          }
        >
          <Fact name="Device Type">{PLATFORMS[device.platform]}</Fact>
          <Fact name="Hostname">{details?.hostname}</Fact>
          <Fact name="Address">{details?.address ?? "Unknown"}</Fact>
          <Fact name="Owner">{personName(device.ownerId)}</Fact>
          <Fact name="Changes">{device.readOnly ? "Read Only" : "Allowed"}</Fact>
          <p className="mt-3 text-[13px] text-muted">
            Compare this key fingerprint with the one the agent printed on the device.
          </p>
          <p className="mt-1.5 rounded-lg bg-neutral-tint p-3 font-mono text-[13px] break-all">
            {details?.fingerprint}
          </p>
          <Problem text={act.error && describe(act.error)} />
        </Dialog>
      )}
      {asking === "reject" && (
        <Confirm
          title={`Reject ${device.name}`}
          action="Reject"
          onClose={close}
          onConfirm={() => act.mutateAsync("reject")}
        >
          The device moves to Archived and needs a new token to try again.
        </Confirm>
      )}
    </>
  );
};
