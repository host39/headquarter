// What the web app and the Android app around it (ADR-015) say to each other: links, no script
// bridge.

import path from "@web/routes/path";

/** Whether this page runs inside the Android app. */
export const IN_APP = globalThis.navigator?.userAgent.includes("HeadquarterAndroid") ?? false;

/** Opens This Phone in the Android app, whose bar then offers the same places. */
export const thisPhoneLink = (places: string[]) =>
  `headquarter://this-phone?places=${encodeURIComponent(places.join(","))}`;

/** What the code of a new phone's token opens. Browsers keep the token from the server. */
export const phoneCode = (origin: string, token: string) => `${origin}${path.enrollPhone}#${token}`;

/** Fills the enrollment form of the Android app in. */
export function enrollLink(origin: string, token: string): string {
  const query = new URLSearchParams({ hub: new URL(origin).hostname, portal: origin, token });
  return `headquarter://enroll?${query}`;
}
