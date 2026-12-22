// Theme, accent and density of this browser. `public/theme.js` applies them before the first paint.

import { readItem, writeItem } from "@web/storage";
import { useSyncExternalStore } from "react";

export const THEMES = ["light", "dark", "system"] as const;
export const ACCENTS = ["slate", "teal", "green", "plum", "rust", "graphite"] as const;
export const DENSITIES = ["comfortable", "compact"] as const;

export type Appearance = {
  theme: (typeof THEMES)[number];
  accent: (typeof ACCENTS)[number];
  density: (typeof DENSITIES)[number];
};

const KEYS = {
  theme: "headquarter.theme",
  accent: "headquarter.accent",
  density: "headquarter.density",
} as const;

const listeners = new Set<() => void>();

function stored<T extends string>(key: string, choices: readonly T[], fallback: T): T {
  const value = readItem(key);
  return choices.find((choice) => choice === value) ?? fallback;
}

function read(): Appearance {
  return {
    theme: stored(KEYS.theme, THEMES, "system"),
    accent: stored(KEYS.accent, ACCENTS, "slate"),
    density: stored(KEYS.density, DENSITIES, "comfortable"),
  };
}

let current = read();

function show({ theme, accent, density }: Appearance): void {
  const root = document.documentElement;
  root.style.colorScheme = theme === "system" ? "" : theme;
  root.dataset.accent = accent;
  root.dataset.density = density;
}

function update(next: Appearance): void {
  current = next;
  show(next);
  for (const listener of listeners) listener();
}

export function setAppearance(changes: Partial<Appearance>): void {
  const next = { ...current, ...changes };
  writeItem(KEYS.theme, next.theme);
  writeItem(KEYS.accent, next.accent);
  writeItem(KEYS.density, next.density);
  update(next);
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useAppearance(): Appearance {
  return useSyncExternalStore(subscribe, () => current);
}

// Another tab changed it.
globalThis.addEventListener?.("storage", () => update(read()));
