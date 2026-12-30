import path from "@web/routes/path";

export type MailLinkKind = "signIn" | "recovery";

let pending: { kind: MailLinkKind; token: string } | undefined;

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
  if (pending?.kind !== kind) return undefined;
  const { token } = pending;
  pending = undefined;
  return token;
}
