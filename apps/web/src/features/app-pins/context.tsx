import { appPinsApi } from "@web/api/app-pins";
import { describe } from "@web/api/client";
import { getToken, subscribeToken } from "@web/auth/token";
import { notify } from "@web/components/Shell/Notices";
import { markPinned } from "@web/features/app-pins/envelope";
import { PinSession, type PinsView } from "@web/features/app-pins/session";
import { useApps } from "@web/hooks/data";
import { createContext, type FC, type ReactNode, useContext, useEffect, useState } from "react";

type AppPinsContext = { view: PinsView; session?: PinSession };

const AppPins = createContext<AppPinsContext>({ view: { kind: "loading" } });
const refreshMillis = 15_000;

type ProviderProps = { token: string; account: string; children: ReactNode };

/** Mount with a new React key when the signed-in session or account changes. */
export const AppPinsProvider: FC<ProviderProps> = ({ token, account, children }) => {
  const [context, setContext] = useState<AppPinsContext>({ view: { kind: "loading" } });
  useEffect(() => {
    const cancellation = new AbortController();
    const active = () => {
      if (cancellation.signal.aborted || getToken() !== token) {
        throw new DOMException("The sign-in ended.", "AbortError");
      }
    };
    const session = new PinSession(
      appPinsApi(token, cancellation.signal),
      window.location.origin,
      account,
      active,
      (view) => setContext({ session, view })
    );
    const refresh = () => session.refresh();
    const close = () => {
      cancellation.abort();
      session.close();
    };
    const unsubscribe = subscribeToken(() => {
      if (getToken() === token) return;
      close();
      setContext({ view: { kind: "loading" } });
    });
    const timer = window.setInterval(refresh, refreshMillis);
    window.addEventListener("focus", refresh);
    setContext({ session, view: { kind: "loading" } });
    refresh();
    return () => {
      close();
      unsubscribe();
      window.clearInterval(timer);
      window.removeEventListener("focus", refresh);
    };
  }, [account, token]);
  return <AppPins.Provider value={context}>{children}</AppPins.Provider>;
};

export const useAppPins = () => useContext(AppPins);

export function usePinnedApps() {
  const apps = useApps();
  const { view } = useAppPins();
  const pins = "pins" in view ? view.pins : [];
  return { ...apps, data: apps.data && markPinned(apps.data, pins) };
}

export function usePin() {
  const { session, view } = useAppPins();
  const [pending, setPending] = useState(false);
  return {
    disabled: pending || !session || (view.kind !== "legacy" && view.kind !== "ready"),
    change: (key: string, pinned: boolean) => {
      if (!session || pending) return;
      setPending(true);
      void session
        .setPinned(key, pinned)
        .catch((error: unknown) => {
          if (!(error instanceof DOMException && error.name === "AbortError"))
            notify(describe(error));
        })
        .finally(() => setPending(false));
    },
  };
}
