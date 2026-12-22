import { useSyncExternalStore } from "react";

function subscribe(listener: () => void) {
  window.addEventListener("hashchange", listener);
  return () => window.removeEventListener("hashchange", listener);
}

/** The secret of a link. Browsers do not send this part of an address to servers. */
export function useSecretLink(): string {
  return useSyncExternalStore(subscribe, () => window.location.hash.slice(1));
}
