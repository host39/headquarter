import {
  authRoutes,
  codeForServer,
  emailChangeBodySchema,
  emailChangeRequestSchema,
  emailConfirmRequestSchema,
  emailDeviceBodySchema,
  emailStartBodySchema,
  emailStartRequestSchema,
  emailVerifyRequestSchema,
  mfaChallengeBodySchema,
  redeemPasswordRecovery,
  signInBodySchema,
  startPasswordRecovery,
  userBodySchema,
} from "@rsauth/contracts";
import { ApiError, apiFetch, send } from "@web/api/client";
import type { Challenge } from "@web/auth/account";
import type { MailLinkKind } from "@web/auth/mail-link";
import { getToken, setToken } from "@web/auth/token";
import { readItem, writeItem } from "@web/storage";

const route = (path: string) => `/api${path}`;
const post = (json: unknown) => ({ method: "POST" as const, json });
const mailPost = async (path: string, body: unknown): Promise<unknown> =>
  (await send(route(path), { ...post(body), anonymous: true })).json();
const deviceKey = (email: string) => `headquarter.email-device.${email.trim().toLowerCase()}`;

export type MailProof =
  { email: string; code: string; requests: readonly string[] } | { token: string };

async function boundCode(typed: string): Promise<string> {
  const code = await codeForServer(window.location.origin, typed);
  if (!code) throw new Error("This code is not valid for this Headquarter address.");
  return code;
}

function knownEmailDevice(email: string): string | undefined {
  const saved = readItem(deviceKey(email));
  if (!saved) return;
  try {
    const { data } = emailDeviceBodySchema.parse(JSON.parse(saved));
    if (Date.parse(data.expiresAt) > Date.now()) return data.device;
  } catch {
    // An unreadable preference can be replaced when the browser signs in again.
  }
  writeItem(deviceKey(email), null);
}

/** A verified browser gets its own mail allowance, including when signed out later. */
export async function keepEmailDevice(email: string, session: string): Promise<void> {
  if (getToken() !== session || knownEmailDevice(email)) return;
  try {
    const response = await apiFetch(route(authRoutes.emailDevice), emailDeviceBodySchema, {
      method: "POST",
    });
    if (getToken() === session) writeItem(deviceKey(email), JSON.stringify(response));
  } catch {
    // The allowance is optional. Public mail still works while the request is unavailable.
  }
}

export async function beginEmail(kind: MailLinkKind, email: string, captcha?: string) {
  const input = { email, captcha, device: knownEmailDevice(email) };
  if (kind === "recovery") return startPasswordRecovery(mailPost, input);
  const request = emailStartRequestSchema.parse(input);
  return emailStartBodySchema.parse(await mailPost(authRoutes.emailStart, request)).data;
}

function invalidCode(error: unknown): boolean {
  return error instanceof ApiError && error.code === "INVALID_CODE";
}

/** A throttled resend can return a handle without a mail. Keep earlier handles usable. */
async function verifyProof<T>(
  proof: MailProof,
  verify: (
    input: { token: string } | { email: string; code: string; request: string }
  ) => Promise<T>
): Promise<T> {
  if ("token" in proof) return verify(proof);
  const code = await boundCode(proof.code);
  for (const request of proof.requests) {
    try {
      return await verify({ email: proof.email, code, request });
    } catch (error) {
      if (!invalidCode(error)) throw error;
    }
  }
  throw new Error("This code could not be verified. Request another email.");
}

export async function redeemRecovery(proof: MailProof) {
  return verifyProof(proof, (input) => redeemPasswordRecovery(mailPost, input));
}

export async function signInByEmail(proof: MailProof): Promise<Challenge | null> {
  const response = await verifyProof(proof, (input) =>
    send(route(authRoutes.emailVerify), {
      ...post(emailVerifyRequestSchema.parse(input)),
      anonymous: true,
    })
  );
  const body: unknown = await response.json();
  if (response.status === 202) {
    const { data } = mfaChallengeBodySchema.parse(body);
    if (data.status !== "mfa_required") {
      throw new Error("This account needs to enroll a second factor. Contact an administrator.");
    }
    return { challenge: data.challenge };
  }
  setToken(signInBodySchema.parse(body).data.token);
  return null;
}

export async function changeEmail(email: string): Promise<void> {
  const request = emailChangeRequestSchema.parse({ email });
  await apiFetch(route(authRoutes.emailChange), emailChangeBodySchema, post(request));
}

export async function confirmEmail(typed: string, session: string) {
  const request = emailConfirmRequestSchema.parse({ code: await boundCode(typed) });
  if (getToken() !== session) throw new Error("Your sign-in changed. Open Account Settings again.");
  return (await apiFetch(route(authRoutes.emailConfirm), userBodySchema, post(request))).data;
}

export async function removeEmail() {
  return (await apiFetch(route(authRoutes.email), userBodySchema, { method: "DELETE" })).data;
}
