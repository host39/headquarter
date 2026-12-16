import { usePreference } from "@web/portal";
import type { ReactNode } from "react";
import { createContext, useContext, useEffect } from "react";
export const accents = ["HQ Slate", "Teal", "Green", "Purple", "Rust", "Graphite"];
const defaults = { theme: "Light", density: "Comfortable", accent: accents[0] };
const preferences = createContext<[typeof defaults, (next: typeof defaults) => void]>([
  defaults,
  () => {},
]);
export function useAppearance() {
  return useContext(preferences);
}
export function Layout({ children }: { children: ReactNode }) {
  const state = usePreference("appearance", defaults);
  const [appearance] = state;
  useEffect(() => {
    const root = document.documentElement;
    root.dataset.density = appearance.density;
    root.dataset.theme = appearance.theme;
    root.dataset.accent = appearance.accent;
  }, [appearance]);
  return <preferences.Provider value={state}>{children}</preferences.Provider>;
}
