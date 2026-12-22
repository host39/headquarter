import type { DeviceDto } from "@headquarter/contracts";
import { Dot, Pill, type Tone } from "@web/components/Pill";
import { DEVICE_STATUSES, type DeviceStatus, statusOf } from "@web/lib/devices";
import type { FC, ReactNode } from "react";
import { LuBan, LuClock } from "react-icons/lu";

const LOOKS: Record<DeviceStatus, [Tone, ReactNode]> = {
  online: ["up", <Dot key="dot" />],
  stale: ["degraded", <LuClock key="clock" aria-hidden />],
  offline: ["neutral", <Dot key="dot" hollow />],
  pending: ["accent", <LuClock key="clock" aria-hidden />],
  rejected: ["neutral", <LuBan key="ban" aria-hidden />],
  revoked: ["neutral", <LuBan key="ban" aria-hidden />],
};

export const StatusPill: FC<{ device: DeviceDto }> = ({ device }) => {
  const status = statusOf(device);
  const [tone, icon] = LOOKS[status];
  return (
    <Pill tone={tone} icon={icon}>
      {DEVICE_STATUSES[status]}
    </Pill>
  );
};
