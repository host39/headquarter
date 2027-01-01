import type { DeviceDto, TelemetryDto } from "@headquarter/contracts";
import { answerChange } from "@web/api/devices";
import { Button, ButtonLink } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { Approval } from "@web/components/Device/Approval";
import { DeviceIcon } from "@web/components/Device/DeviceIcon";
import { StatusPill } from "@web/components/Device/StatusPill";
import { Pill } from "@web/components/Pill";
import { usePersonName } from "@web/hooks/data";
import { useChange } from "@web/hooks/useChange";
import type { Attention } from "@web/lib/attention";
import { percent } from "@web/lib/fields";
import { ago } from "@web/lib/time";
import { devicePath } from "@web/routes/path";
import type { FC, ReactNode } from "react";
import { LuClock, LuKeyRound, LuTriangleAlert, LuX } from "react-icons/lu";
import { Link } from "react-router-dom";

/** Takes back a change that was not sent yet. */
export const CancelChange: FC<{ command: string }> = ({ command }) => {
  const cancel = useChange(() => answerChange(command, "cancel"), ["activity", "commands"]);
  return (
    <Button
      small
      className="max-md:flex-1"
      disabled={cancel.isPending}
      onClick={() => cancel.mutate(undefined)}
    >
      Cancel
    </Button>
  );
};

/** Approve and Decline for a change that waits for the owner. */
export const AnswerChange: FC<{ command: string }> = ({ command }) => {
  const answer = useChange(
    (choice: "approve" | "decline") => answerChange(command, choice),
    ["activity", "commands"]
  );
  return (
    <>
      <Button
        small
        className="max-md:flex-1"
        disabled={answer.isPending}
        onClick={() => answer.mutate("decline")}
      >
        Decline
      </Button>
      <Button
        small
        variant="primary"
        className="max-md:flex-1"
        disabled={answer.isPending}
        onClick={() => answer.mutate("approve")}
      >
        Approve
      </Button>
    </>
  );
};

const View: FC<{ device: DeviceDto; tab?: string; children: string }> = ({
  device,
  tab,
  children,
}) => (
  <ButtonLink small to={devicePath(device.id, tab)}>
    {children}
  </ButtonLink>
);

type RowProps = { item: Attention; report: TelemetryDto | undefined; first: boolean };

const Row: FC<RowProps> = ({ item, report, first }) => {
  const personName = usePersonName();
  const { device } = item;
  const tab = item.what === "failed" ? "activity" : undefined;
  const [pill, text, actions]: [ReactNode, string, ReactNode] = (() => {
    switch (item.what) {
      case "pending":
        return [
          <StatusPill key="pill" device={device} />,
          `Enrolled ${ago(device.createdAt)} for ${personName(device.ownerId)}.${device.readOnly ? " Read only." : ""}`,
          <Approval key="actions" device={device} keys={first} />,
        ];
      case "waiting":
        return [
          <Pill key="pill" tone="accent" icon={<LuClock aria-hidden />}>
            Waiting For You
          </Pill>,
          `${item.text}.`,
          <AnswerChange key="actions" command={item.id} />,
        ];
      case "stale":
        return [
          <StatusPill key="pill" device={device} />,
          `Last report ${ago(device.lastSeenAt)}.`,
          <View key="actions" device={device}>
            View
          </View>,
        ];
      case "key":
        return [
          <Pill key="pill" tone="down" icon={<LuKeyRound aria-hidden />}>
            Key Conflict
          </Pill>,
          "Its key was used from two addresses.",
          <View key="actions" device={device}>
            Review
          </View>,
        ];
      case "failed":
        return [
          <Pill key="pill" tone="down" icon={<LuX aria-hidden />}>
            Failed
          </Pill>,
          `${item.text} did not apply.`,
          <View key="actions" device={device} tab={tab}>
            Review
          </View>,
        ];
      case "disk":
        return [
          <Pill key="pill" tone="degraded" icon={<LuTriangleAlert aria-hidden />}>
            Disk {percent(item.used)}
          </Pill>,
          `${item.mount} is ${percent(item.used)} full.`,
          <View key="actions" device={device}>
            View
          </View>,
        ];
    }
  })();
  return (
    <li className="relative flex flex-wrap items-center gap-3 border-b border-divider px-4 py-(--row) last:border-b-0">
      <DeviceIcon device={device} report={report} />
      <div className="min-w-48 flex-1">
        <p className="flex flex-wrap items-center gap-x-2 gap-y-1 max-md:justify-between">
          {/* On phones the whole row opens the device, so it needs no button for that. */}
          <Link
            data-row
            to={devicePath(device.id, tab)}
            className="font-medium hover:text-accent max-md:after:absolute max-md:after:inset-0"
          >
            {device.name}
          </Link>
          {pill}
        </p>
        <p className="text-[13px] break-words text-muted">{text}</p>
      </div>
      <div className="relative flex gap-2 max-md:w-full max-md:has-[a]:hidden">{actions}</div>
    </li>
  );
};

type AttentionCardProps = {
  items: Attention[];
  reports: Map<string, TelemetryDto>;
  /** What could not be loaded, so the list may lack rows. */
  missing: string;
};

export const AttentionCard: FC<AttentionCardProps> = ({ items, reports, missing }) => (
  <Card title="Needs Attention" note={missing ? undefined : items.length}>
    {missing && (
      <p role="alert" className="px-4 py-3 text-muted">
        This list may be incomplete. Not loaded: {missing}.
      </p>
    )}
    {items.length === 0 ? (
      !missing && <p className="px-4 py-8 text-center text-muted">Nothing Needs Attention</p>
    ) : (
      <ul>
        {items.map((item, index) => (
          <Row key={item.id} item={item} report={reports.get(item.device.id)} first={index === 0} />
        ))}
      </ul>
    )}
  </Card>
);
