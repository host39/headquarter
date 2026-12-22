import { Pill, type Tone } from "@web/components/Pill";
import { OUTCOMES, type Outcome } from "@web/lib/activity";
import type { FC, ReactNode } from "react";
import { LuBan, LuCheck, LuClock, LuLock, LuShield, LuX } from "react-icons/lu";

const LOOKS: Record<Outcome, [Tone, ReactNode?]> = {
  done: ["neutral"],
  applied: ["up", <LuCheck key="icon" aria-hidden />],
  failed: ["down", <LuX key="icon" aria-hidden />],
  noResult: ["down", <LuX key="icon" aria-hidden />],
  refused: ["refused", <LuLock key="icon" aria-hidden />],
  queued: ["neutral", <LuClock key="icon" aria-hidden />],
  sent: ["neutral", <LuClock key="icon" aria-hidden />],
  awaitingOwner: ["accent", <LuClock key="icon" aria-hidden />],
  expired: ["degraded", <LuClock key="icon" aria-hidden />],
  cancelled: ["neutral", <LuBan key="icon" aria-hidden />],
  policy: ["accent", <LuShield key="icon" aria-hidden />],
};

export const OutcomePill: FC<{ outcome: Outcome }> = ({ outcome }) => {
  const [tone, icon] = LOOKS[outcome];
  return (
    <Pill tone={tone} icon={icon}>
      {OUTCOMES[outcome]}
    </Pill>
  );
};
