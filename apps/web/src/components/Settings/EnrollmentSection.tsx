import type { EnrollmentTokenDto } from "@headquarter/contracts";
import { useQuery } from "@tanstack/react-query";
import { cancelToken, fetchHubKey, fetchTokens, rotateHubKey } from "@web/api/devices";
import { Button } from "@web/components/Button/Button";
import { Card, Fact } from "@web/components/Card/Card";
import { Confirm } from "@web/components/Dialog/Confirm";
import { useOpen } from "@web/components/Shell/ShellContext";
import { Loaded } from "@web/components/Suspense/Loaded";
import { DataTable } from "@web/components/Table/DataTable";
import { useDevices, usePersonName } from "@web/hooks/data";
import { useChange } from "@web/hooks/useChange";
import { PLATFORMS } from "@web/lib/devices";
import { count } from "@web/lib/text";
import { when } from "@web/lib/time";
import { type FC, useState } from "react";
import { LuPlus } from "react-icons/lu";

export const EnrollmentSection: FC = () => (
  <>
    <TokensCard />
    <HubKeyCard />
  </>
);

const TokensCard: FC = () => {
  const open = useOpen();
  const tokens = useQuery({ queryKey: ["tokens"], queryFn: fetchTokens });
  const personName = usePersonName();
  const cancel = useChange(cancelToken, ["tokens", "activity"]);
  const button = ({ id, name }: EnrollmentTokenDto) => (
    <Button
      small
      aria-label={`Cancel The Token For ${name}`}
      disabled={cancel.isPending}
      onClick={() => cancel.mutate(id)}
    >
      Cancel
    </Button>
  );
  return (
    <Card
      title="Open Tokens"
      actions={
        <Button small variant="primary" onClick={() => open({ what: "enroll" })}>
          <LuPlus aria-hidden />
          Enroll Device
        </Button>
      }
    >
      <Loaded of={tokens} empty={tokens.data?.length === 0 && "No Open Tokens"}>
        <DataTable
          rows={tokens.data ?? []}
          rowKey={({ id }) => id}
          columns={[
            {
              label: "Device",
              cell: ({ name }) => <span className="text-sm font-medium">{name}</span>,
            },
            { label: "Type", cell: ({ platform }) => PLATFORMS[platform] },
            { label: "Owner", cell: ({ ownerId }) => personName(ownerId) },
            { label: "Read Only", cell: ({ readOnly }) => (readOnly ? "Yes" : "No") },
            {
              label: "Require Approval",
              cell: ({ requireApproval }) => (requireApproval ? "Yes" : "No"),
            },
            {
              label: "Expires",
              className: "whitespace-nowrap text-muted",
              cell: ({ expiresAt }) => when(expiresAt),
            },
            { label: "", className: "text-right", cell: button },
          ]}
          card={(token) => (
            <div className="flex items-center gap-3">
              <div className="min-w-0 flex-1">
                <p className="font-medium">{token.name}</p>
                <p className="text-[13px] text-muted">
                  {PLATFORMS[token.platform]} · Expires {when(token.expiresAt)}
                </p>
              </div>
              {button(token)}
            </div>
          )}
        />
      </Loaded>
    </Card>
  );
};

type Step = "start" | "cancel" | "complete";

const STEPS: Record<Step, { title: string; action: string }> = {
  start: { title: "Change Hub Key", action: "Start" },
  cancel: { title: "Keep The Current Key", action: "Keep It" },
  complete: { title: "Switch To The New Key", action: "Switch" },
};

/** The key that devices know the hub by, and its change in two steps. */
const HubKeyCard: FC = () => {
  const key = useQuery({ queryKey: ["hub-key"], queryFn: fetchHubKey });
  const devices = useDevices().data ?? [];
  const [step, setStep] = useState<Step>();
  const rotate = useChange(rotateHubKey, ["hub-key", "activity"], { quiet: true });
  const { data } = key;
  const behind = (data?.behind ?? []).map(
    (id) => devices.find((device) => device.id === id)?.name ?? id
  );
  const changing = data?.nextPin != null;
  const unfinished = data?.announced === false;
  const explanations: Record<Step, string> = {
    start:
      "Devices learn the new key the next time they connect. Nothing changes until you switch.",
    cancel: "The new key is thrown away.",
    complete:
      behind.length > 0
        ? `These devices do not know the new key yet and must enroll again: ${behind.join(", ")}.`
        : "Every device knows the new key.",
  };
  return (
    <Card
      title="Hub Key"
      padded
      actions={
        changing ? (
          <>
            <Button small onClick={() => setStep("cancel")}>
              Keep The Current Key
            </Button>
            {unfinished ? (
              <Button small variant="primary" onClick={() => setStep("start")}>
                Start Again
              </Button>
            ) : (
              <Button small variant="primary" onClick={() => setStep("complete")}>
                Switch
              </Button>
            )}
          </>
        ) : (
          <Button small onClick={() => setStep("start")}>
            Change Key
          </Button>
        )
      }
    >
      <Loaded of={key}>
        <Fact name="Fingerprint">
          <code className="font-mono text-xs break-all">{data?.fingerprint}</code>
        </Fact>
        {changing && (
          <>
            <Fact name="New Fingerprint">
              <code className="font-mono text-xs break-all">{data?.nextFingerprint}</code>
            </Fact>
            <Fact name="Not Ready">
              {unfinished && "The start did not finish, so no device was told. Start again."}
              {!unfinished &&
                (behind.length > 0
                  ? `${count(behind.length, "device")}: ${behind.join(", ")}`
                  : "None")}
            </Fact>
          </>
        )}
      </Loaded>
      {step && (
        <Confirm
          title={STEPS[step].title}
          action={STEPS[step].action}
          onClose={() => setStep(undefined)}
          onConfirm={() => rotate.mutateAsync(step)}
        >
          {explanations[step]}
        </Confirm>
      )}
    </Card>
  );
};
