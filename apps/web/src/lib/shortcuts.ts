import { useEffect, useRef } from "react";

const handlers = new Map<string, (() => void)[]>();

/** Keys such as `e`, `?` or `g d` (one after the other) run `action` while the screen is open. */
export function useShortcut(keys: string, action: (() => void) | false | undefined): void {
  const latest = useRef(action);
  latest.current = action;
  const enabled = Boolean(action);
  useEffect(() => {
    if (!enabled) return;
    const run = () => {
      if (latest.current) latest.current();
    };
    handlers.set(keys, [run, ...(handlers.get(keys) ?? [])]);
    return () => {
      const others = handlers.get(keys)?.filter((other) => other !== run) ?? [];
      handlers.set(keys, others);
    };
  }, [keys, enabled]);
}

const SEQUENCE_MS = 1000;
let started = 0;

function typing(target: EventTarget | null): boolean {
  return target instanceof HTMLElement && target.closest("input, select, textarea") !== null;
}

function run(keys: string, event: KeyboardEvent): boolean {
  const action = handlers.get(keys)?.[0];
  if (!action) return false;
  event.preventDefault();
  action();
  return true;
}

function onKeyDown(event: KeyboardEvent): void {
  const key = event.key.toLowerCase();
  if (key === "k" && (event.ctrlKey || event.metaKey) && !document.querySelector("dialog[open]")) {
    run("ctrl k", event);
    return;
  }
  // Open dialogs and menus have their own keys.
  if (document.querySelector("dialog[open], [popover]:popover-open")) return;
  if (event.ctrlKey || event.metaKey || event.altKey || typing(event.target)) return;
  const second = performance.now() - started < SEQUENCE_MS;
  started = 0;
  if (second && run(`g ${key}`, event)) return;
  if (key === "g") started = performance.now();
  else run(key, event);
}

/** Listens for the keys of every `useShortcut`. */
export function useShortcuts(): void {
  useEffect(() => {
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);
}

/** Moves the focus along the rows of a list, for `J` and `K`. */
export function useRowKeys(): void {
  const move = (by: number) => {
    const rows = [...document.querySelectorAll<HTMLElement>("[data-row]")].filter((row) =>
      row.checkVisibility()
    );
    const at = rows.indexOf(document.activeElement as HTMLElement);
    const next = at < 0 ? 0 : Math.min(rows.length - 1, Math.max(0, at + by));
    rows[next]?.focus();
  };
  useShortcut("j", () => move(1));
  useShortcut("k", () => move(-1));
}
