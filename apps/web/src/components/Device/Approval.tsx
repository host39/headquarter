import type { DeviceDto } from "@headquarter/contracts";
import { describe } from "@web/api/client";
import { actOnDevice, fetchDevice } from "@web/api/devices";
import { isAdministrator, useUser } from "@web/auth/session";
import { Button } from "@web/components/Button/Button";
import { Fact } from "@web/components/Card/Card";
import { Confirm } from "@web/components/Dialog/Confirm";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Problem } from "@web/components/Form/Problem";
import { usePersonName } from "@web/hooks/data";
import { useChange } from "@web/hooks/useChange";
import { useFetch } from "@web/hooks/useFetch";
import { PLATFORMS } from "@web/lib/devices";
import { useShortcut } from "@web/lib/shortcuts";
import { type FC, useState } from "react";

type ApprovalProps = {
  device: DeviceDto;
  /** Whether `A` and `R` answer for this device. */
  keys?: boolean;
};

/** The device an approval would replace. Nobody replaces one they have not been shown. */
function useReplaced({ name, replaces }: DeviceDto, enabled: boolean) {
  const { data, error } = useFetch((signal) => fetchDevice(replaces ?? "", signal), {
    key: [replaces],
    topic: "devices",
    enabled: enabled && replaces !== null,
  });
  return {
    replaced: data,
    blind: replaces !== null && !data,
    title: replaces ? `Replace ${data?.name ?? "A Device"}` : `Approve ${name}`,
    failure: error,
  };
}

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
  const { replaced, blind, title, failure } = useReplaced(device, administrator);
  const problem = act.error ?? failure;
  const approve = device.replaces ? "Replace" : "Approve";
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
          title={title}
          onClose={close}
          onSubmit={() => !blind && act.mutate("approve", { onSuccess: close })}
          footer={
            <>
              <Button onClick={close}>Cancel</Button>
              <Button type="submit" variant="primary" disabled={act.isPending || blind}>
                {approve}
              </Button>
            </>
          }
        >
          {device.replaces && (
            <>
              <p className="mb-3 text-[13px]">
                This replaces a device you already have. Its old key stops working for good, so the
                machine that runs it now can no longer connect.
              </p>
              <Fact name="Replaced Device">{replaced?.name}</Fact>
              <Fact name="Its Owner">{replaced && personName(replaced.ownerId)}</Fact>
            </>
          )}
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
          <Problem text={problem ? describe(problem) : null} />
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
