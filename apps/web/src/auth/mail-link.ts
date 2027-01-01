import { getToken, subscribeToken } from "@web/auth/token";
import path from "@web/routes/path";

export type MailLinkKind = "signIn" | "recovery";

type MailLink = { kind: MailLinkKind; token: string };
let pending: MailLink | undefined;
let afterSignOut: { take: () => MailLink | undefined; cancel: () => void } | undefined;

/** Carry a link only to the same history entry after this account signs out. */
export function keepMailLinkForSignOut(
  kind: MailLinkKind,
  token: string
): (() => void) | undefined {
  const session = getToken();
  if (!session) return;
  afterSignOut?.cancel();
  const historyKey: unknown = window.history.state?.key;
  const pathname = window.location.pathname;
  const sameEntry = () =>
    pathname === window.location.pathname && historyKey === window.history.state?.key;
  let signedOut = false;
  const stop = subscribeToken(() => {
    if (!signedOut && sameEntry() && getToken() === null) signedOut = true;
    else if (getToken() !== session || signedOut) cancel();
  });
  const cancel = () => {
    stop();
    if (afterSignOut?.cancel === cancel) afterSignOut = undefined;
  };
  afterSignOut = {
    take: () => {
      if (!signedOut) return undefined;
      cancel();
      return getToken() === null && sameEntry() ? { kind, token } : undefined;
    },
    cancel,
  };
  // A token-keyed remount on this landing page is the expected transition.
  return () => {
    if (!signedOut || !sameEntry()) cancel();
  };
}

/** Scrub the intended landing URL before the router reads it. */
export function captureMailLink(): void {
  const { pathname, hash, protocol, hostname } = window.location;
  const kind =
    pathname === path.emailSignIn
      ? "signIn"
      : pathname === path.recoverPassword
        ? "recovery"
        : null;
  if (!kind || !hash) return;
  window.history.replaceState(window.history.state, "", pathname);
  const trusted =
    protocol === "https:" ||
    (protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(hostname));
  const [token, ...duplicates] = new URLSearchParams(hash.slice(1)).getAll("token");
  if (trusted && token && token.length <= 128 && !duplicates.length) pending = { kind, token };
}

/** Hand the link to the page once. The page still waits for an explicit continuation. */
export function takeMailLink(kind: MailLinkKind): string | undefined {
  if (!pending) {
    const carried = afterSignOut?.take();
    return carried?.kind === kind ? carried.token : undefined;
  }
  if (pending.kind !== kind) return undefined;
  const { token } = pending;
  pending = undefined;
  return token;
}
