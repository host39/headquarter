// The session token. It lives in `localStorage`, so people stay signed in. The server sends a
// strict Content-Security-Policy, and the app loads no scripts of others that could read it.

import { readItem, writeItem } from "@web/storage";

const TOKEN_KEY = "headquarter.token";

const listeners = new Set<() => void>();
let current = readItem(TOKEN_KEY);

export function getToken(): string | null {
  return current;
}

/** Signs in with `token`, or out with `null`. */
export function setToken(token: string | null): void {
  if (token === current) return;
  current = token;
  writeItem(TOKEN_KEY, token);
  for (const listener of listeners) listener();
}

export function subscribeToken(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

// Another tab signed in or out.
globalThis.addEventListener?.("storage", (event) => {
  if (event.key !== TOKEN_KEY && event.key !== null) return;
  current = readItem(TOKEN_KEY);
  for (const listener of listeners) listener();
});

// The device token of an account that signed in here: it gives this browser a lockout of its own,
// so that strangers who guess at the password cannot lock its owner out. It stays after signing out.
const deviceKey = (username: string) => `headquarter.device.${username.trim().toLowerCase()}`;

export function deviceToken(username: string): string | undefined {
  return readItem(deviceKey(username)) ?? undefined;
}

export function keepDeviceToken(username: string, token: string | null | undefined): void {
  if (token) writeItem(deviceKey(username), token);
}
