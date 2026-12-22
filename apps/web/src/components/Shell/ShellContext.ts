import { createContext, useContext } from "react";

export type ChangeKind = "hosts.entries" | "dns.servers" | "routes.static" | "agent.update";

/** The dialogs that every screen can open. */
export type Opened =
  | { what: "search" }
  | { what: "shortcuts" }
  | { what: "enroll" }
  | { what: "change"; kind?: ChangeKind; deviceId?: string };

export const ShellContext = createContext<(opened: Opened) => void>(() => undefined);

export const useOpen = () => useContext(ShellContext);
