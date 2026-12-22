import { readItem, writeItem } from "@web/storage";
import { useState } from "react";

export const HOME_CARDS = {
  attention: "Needs Attention",
  devices: "Devices At A Glance",
  apps: "Pinned Apps",
  changes: "Recent Changes",
} as const;

export type HomeCard = keyof typeof HOME_CARDS;

const KEY = "headquarter.home.hidden";

/** The cards of Home that this browser hides. */
export function useHiddenCards() {
  const [hidden, setHidden] = useState(() => (readItem(KEY) ?? "").split(" ").filter(Boolean));
  const toggle = (card: HomeCard) => {
    const next = hidden.includes(card)
      ? hidden.filter((other) => other !== card)
      : [...hidden, card];
    writeItem(KEY, next.join(" ") || null);
    setHidden(next);
  };
  return { shows: (card: HomeCard) => !hidden.includes(card), toggle };
}
