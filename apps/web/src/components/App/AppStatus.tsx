import type { AppAccess, AppStatus } from "@headquarter/contracts";
import { Pill, type Tone } from "@web/components/Pill";
import type { FC, ReactNode } from "react";
import {
  LuCheck,
  LuGlobe,
  LuShieldCheck,
  LuTriangleAlert,
  LuUser,
  LuUsers,
  LuX,
} from "react-icons/lu";

const STATUSES: Record<AppStatus, [Tone, ReactNode, string]> = {
  up: ["up", <LuCheck key="icon" aria-hidden />, "Up"],
  degraded: ["degraded", <LuTriangleAlert key="icon" aria-hidden />, "Degraded"],
  down: ["down", <LuX key="icon" aria-hidden />, "Down"],
};

const DOTS: Record<AppStatus, string> = {
  up: "bg-up",
  degraded: "bg-degraded",
  down: "bg-down",
};

export const AppStatusPill: FC<{ status: AppStatus }> = ({ status }) => {
  const [tone, icon, name] = STATUSES[status];
  return (
    <Pill tone={tone} icon={icon}>
      {name}
    </Pill>
  );
};

/** The dot on an app's icon, with its word for screen readers. */
export const AppStatusDot: FC<{ status: AppStatus; className?: string }> = ({
  status,
  className = "",
}) => (
  <span className={`inline-block rounded-full ${DOTS[status]} ${className}`}>
    <span className="sr-only">{STATUSES[status][2]}</span>
  </span>
);

export const appStatusName = (status: AppStatus) => STATUSES[status][2];

const LEVELS: Record<AppAccess, [Tone, ReactNode, string]> = {
  public: ["up", <LuGlobe key="icon" aria-hidden />, "Public"],
  "signed-in": ["accent", <LuUser key="icon" aria-hidden />, "Signed-In Users"],
  managers: ["degraded", <LuUsers key="icon" aria-hidden />, "Managers"],
  administrators: ["refused", <LuShieldCheck key="icon" aria-hidden />, "Administrators"],
};

export const AccessPill: FC<{ access: AppAccess }> = ({ access }) => {
  const [tone, icon, name] = LEVELS[access];
  return (
    <Pill tone={tone} icon={icon}>
      {name}
    </Pill>
  );
};
