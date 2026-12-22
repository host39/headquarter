import type { FC, ReactNode } from "react";

export type Tone = "up" | "degraded" | "down" | "refused" | "accent" | "neutral";

const TONES: Record<Tone, string> = {
  up: "bg-up-tint text-up-fg",
  degraded: "bg-degraded-tint text-degraded-fg",
  down: "bg-down-tint text-down-fg",
  refused: "bg-refused-tint text-refused-fg",
  accent: "bg-accent-tint text-accent-hover",
  neutral: "bg-neutral-tint text-neutral-fg",
};

type PillProps = { tone?: Tone; icon?: ReactNode; children: ReactNode };

export const Pill: FC<PillProps> = ({ tone = "neutral", icon, children }) => (
  <span
    className={`inline-flex h-[22px] shrink-0 items-center gap-1.5 rounded-[11px] px-2 text-xs font-medium whitespace-nowrap ${TONES[tone]}`}
  >
    {icon}
    {children}
  </span>
);

/** The dot of something that is on, or a ring for something that is off. */
export const Dot: FC<{ hollow?: boolean }> = ({ hollow }) => (
  <span
    aria-hidden
    className={`inline-block size-1.75 shrink-0 rounded-full ${hollow ? "border-[1.5px] border-current" : "bg-current"}`}
  />
);
