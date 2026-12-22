import { Button } from "@web/components/Button/Button";
import { Dot } from "@web/components/Pill";
import type { FC } from "react";

type LiveButtonProps = { live: boolean; small?: boolean; onChange: (live: boolean) => void };

/** Keeps loading new lines while it is on. */
export const LiveButton: FC<LiveButtonProps> = ({ live, small, onChange }) => (
  <Button small={small} aria-pressed={live} onClick={() => onChange(!live)}>
    <span className={`flex ${live ? "text-up" : "text-muted"}`}>
      <Dot hollow={!live} />
    </span>
    Live
  </Button>
);
