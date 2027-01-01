import {
  authRoutes,
  bindToServer,
  passkeyBeginBodySchema,
  passkeyFinishRequestSchema,
  signInBodySchema,
  webauthnAuthenticationSchema,
  webauthnBeginRequestSchema,
  webauthnRegistrationSchema,
  webauthnRequestBodySchema,
  webauthnStepUpRequestSchema,
  webauthnVerifyRequestSchema,
} from "@rsauth/contracts";
import { apiFetch, send } from "@web/api/client";
import type { Challenge } from "@web/auth/account";
import { getToken, setToken } from "@web/auth/token";

const route = (path: string) => `/api${path}`;

export function supportsPasskeys() {
  return (
    window.isSecureContext &&
    typeof PublicKeyCredential !== "undefined" &&
    typeof PublicKeyCredential.parseCreationOptionsFromJSON === "function" &&
    typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function" &&
    typeof PublicKeyCredential.prototype.toJSON === "function"
  );
}

async function forHub<T extends { challenge: string }>(options: T, signal?: AbortSignal) {
  if (!supportsPasskeys()) throw new Error("This browser does not support security keys.");
  const challenge = await bindToServer(window.location.origin, options.challenge);
  signal?.throwIfAborted();
  return { ...options, challenge };
}

export async function createCredential(
  options: Parameters<typeof PublicKeyCredential.parseCreationOptionsFromJSON>[0],
  signal?: AbortSignal
) {
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(await forHub(options, signal));
  const created = await navigator.credentials.create({ publicKey, signal });
  if (!(created instanceof PublicKeyCredential)) throw new Error("No security key was added.");
  signal?.throwIfAborted();
  return webauthnRegistrationSchema.parse(created.toJSON());
}

export async function getCredential(
  options: Parameters<typeof PublicKeyCredential.parseRequestOptionsFromJSON>[0],
  signal?: AbortSignal
) {
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(await forHub(options, signal));
  const credential = await navigator.credentials.get({ publicKey, signal });
  if (!(credential instanceof PublicKeyCredential)) throw new Error("No security key answered.");
  signal?.throwIfAborted();
  return webauthnAuthenticationSchema.parse(credential.toJSON());
}

function requireSession(expected = getToken()) {
  if (!expected || expected !== getToken()) {
    throw new Error("Your sign-in changed. Reopen Account Settings.");
  }
  return expected;
}

export async function securityKeyProof(signal?: AbortSignal) {
  const session = requireSession();
  const credential = await requestAssertion(session, signal);
  requireSession(session);
  return credential;
}

async function requestAssertion(session: string, signal?: AbortSignal) {
  const { data } = await apiFetch(
    route(authRoutes.webauthnStepUpBegin),
    webauthnRequestBodySchema,
    {
      method: "POST",
      session,
      signal,
    }
  );
  return getCredential(data, signal);
}

export async function securityKeyStepUp(signal?: AbortSignal) {
  const session = requireSession();
  const credential = await requestAssertion(session, signal);
  requireSession(session);
  await send(route(authRoutes.webauthnStepUpFinish), {
    method: "POST",
    session,
    signal,
    json: webauthnStepUpRequestSchema.parse({ credential }),
  });
}

export async function signInPasskey() {
  if (getToken()) throw new Error("You are already signed in.");
  const { data } = await apiFetch(route(authRoutes.passkeyBegin), passkeyBeginBodySchema, {
    method: "POST",
    anonymous: true,
    json: {},
  });
  const credential = await getCredential(data.options);
  const { data: signed } = await apiFetch(route(authRoutes.passkeyFinish), signInBodySchema, {
    method: "POST",
    anonymous: true,
    json: passkeyFinishRequestSchema.parse({ token: data.token, credential }),
  });
  if (getToken()) {
    await send(route(authRoutes.logout), { method: "POST", session: signed.token }).catch(
      () => undefined
    );
    return;
  }
  setToken(signed.token);
}

export async function verifySecurityKey(step: Challenge) {
  const { data } = await apiFetch(route(authRoutes.webauthnBegin), webauthnRequestBodySchema, {
    method: "POST",
    anonymous: true,
    json: webauthnBeginRequestSchema.parse({ challenge: step.challenge }),
  });
  const credential = await getCredential(data);
  const { data: signed } = await apiFetch(route(authRoutes.webauthnFinish), signInBodySchema, {
    method: "POST",
    anonymous: true,
    json: webauthnVerifyRequestSchema.parse({ challenge: step.challenge, credential }),
  });
  if (getToken()) {
    await send(route(authRoutes.logout), { method: "POST", session: signed.token }).catch(
      () => undefined
    );
    return;
  }
  await step.finish(signed);
}
