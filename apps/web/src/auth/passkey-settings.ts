import {
  type AccessTokenChoice,
  authRoutes,
  factorRemovalRequestSchema,
  passkeyBodySchema,
  passkeyListBodySchema,
  passkeyRenameRequestSchema,
  webauthnCreationBodySchema,
  webauthnRegisterBeginRequestSchema,
  webauthnRegisterRequestSchema,
} from "@rsauth/contracts";
import { ApiError, apiFetch, send } from "@web/api/client";
import { factorProof, type MfaProof, requireMfaSession } from "@web/auth/mfa";
import { createCredential } from "@web/auth/webauthn";

export async function fetchPasskeys(session: string, advertised: boolean, signal: AbortSignal) {
  requireMfaSession(session);
  try {
    const { items } = await apiFetch(`/api${authRoutes.passkeys}`, passkeyListBodySchema, {
      session,
      signal,
    });
    return items;
  } catch (error) {
    // Registration of second-factor keys has no separate flag in setup. Its list route is
    // absent when WebAuthn is off.
    if (!advertised && error instanceof ApiError && error.status === 404) return null;
    throw error;
  }
}

export async function registerPasskey(
  session: string,
  draft: { label: string; passkey: boolean; accessTokens?: AccessTokenChoice },
  signal: AbortSignal
) {
  requireMfaSession(session);
  const { label } = passkeyRenameRequestSchema.parse(draft);
  const { data } = await apiFetch(
    `/api${authRoutes.webauthnRegisterBegin}`,
    webauthnCreationBodySchema,
    {
      method: "POST",
      json: webauthnRegisterBeginRequestSchema.parse({ passkey: draft.passkey }),
      session,
      signal,
    }
  );
  requireMfaSession(session);
  const credential = await createCredential(data, signal);
  requireMfaSession(session);
  await apiFetch(`/api${authRoutes.webauthnRegisterFinish}`, passkeyBodySchema, {
    method: "POST",
    json: webauthnRegisterRequestSchema.parse({ ...draft, label, credential }),
    session,
    signal,
  });
}

export async function renamePasskey(
  session: string,
  id: string,
  label: string,
  signal: AbortSignal
) {
  requireMfaSession(session);
  await send(`/api${authRoutes.passkey(id)}`, {
    method: "PATCH",
    json: passkeyRenameRequestSchema.parse({ label }),
    session,
    signal,
  });
}

export async function removePasskey(
  session: string,
  id: string,
  proof: MfaProof,
  accessTokens: AccessTokenChoice | undefined,
  signal: AbortSignal
) {
  requireMfaSession(session);
  await send(`/api${authRoutes.passkey(id)}`, {
    method: "DELETE",
    json: factorRemovalRequestSchema.parse({ ...factorProof(proof), accessTokens }),
    session,
    signal,
  });
}
