import type { DeviceDto, TelemetryDto } from "@headquarter/contracts";
import { type DeviceKind, kindOf } from "@web/lib/devices";
import type { FC } from "react";
import type { IconType } from "react-icons";
import { LuCpu, LuLaptop, LuRouter, LuServer, LuSmartphone } from "react-icons/lu";

const ICONS: Record<DeviceKind, IconType> = {
  server: LuServer,
  pi: LuCpu,
  laptop: LuLaptop,
  router: LuRouter,
  phone: LuSmartphone,
};

type DeviceIconProps = {
  device: DeviceDto;
  report?: TelemetryDto;
  large?: boolean;
  small?: boolean;
};

export const DeviceIcon: FC<DeviceIconProps> = ({ device, report, large, small }) => {
  const Icon = ICONS[kindOf(device, report)];
  return (
    <span
      className={`device-tile ${large ? "size-12 rounded-xl text-2xl" : ""} ${small ? "size-5 rounded-md text-xs" : ""}`}
    >
      <Icon aria-hidden />
    </span>
  );
};
