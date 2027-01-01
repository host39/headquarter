import { getToken, subscribeToken } from "@web/auth/token";
import { createContext, type ReactNode, useContext, useState } from "react";

/** Data refreshed together after a change. */
export type Topic =
  | "devices"
  | "activity"
  | "alerts"
  | "commands"
  | "tokens"
  | "passkeys"
  | "hub-key"
  | "apps"
  | "people"
  | "sessions"
  | "me";

type Reload = () => Promise<void>;

function createRefresh(token: string | null) {
  const readers = new Map<Reload, Topic>();
  const isCurrent = () => token === getToken();
  return {
    isCurrent,
    watch(controller: AbortController) {
      const cancel = () => {
        if (!isCurrent()) controller.abort();
      };
      cancel();
      return subscribeToken(cancel);
    },
    register(topic: Topic, reload: Reload) {
      readers.set(reload, topic);
      return () => {
        readers.delete(reload);
      };
    },
    async refresh(topics: Topic[]) {
      if (!isCurrent()) return;
      await Promise.all(
        Array.from(readers, ([reload, topic]) => topics.includes(topic) && reload())
      );
    },
  };
}

const RefreshContext = createContext<ReturnType<typeof createRefresh> | null>(null);

export function RefreshScope({ token, children }: { token: string | null; children: ReactNode }) {
  const [refresh] = useState(() => createRefresh(token));
  return <RefreshContext value={refresh}>{children}</RefreshContext>;
}

export function useRefresh() {
  const refresh = useContext(RefreshContext);
  if (!refresh) throw new Error("This screen needs a data scope.");
  return refresh;
}
