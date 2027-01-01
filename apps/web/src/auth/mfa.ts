import {
  type AccessTokenChoice,
  authRoutes,
  factorRemovalRequestSchema,
  mfaCodeRequestSchema,
  recoveryCodesBodySchema,
  totpBeginRequestSchema,
  totpConfirmRequestSchema,
  totpSetupBodySchema,
  type webauthnAuthenticationSchema,
} from "@rsauth/contracts";
import { apiFetch, send } from "@web/api/client";
import { getToken } from "@web/auth/token";

export type MfaProof = string | ReturnType<typeof webauthnAuthenticationSchema.parse>;

export function factorProof(proof: MfaProof) {
  return typeof proof === "string" ? { code: proof } : { credential: proof };
}

export function requireMfaSession(session: string): void {
  if (getToken() !== session) throw new Error("Your sign-in changed. Reopen Account Settings.");
}

export async function beginTotp() {
  const { data } = await apiFetch(`/api${authRoutes.totpBegin}`, totpSetupBodySchema, {
    method: "POST",
    json: totpBeginRequestSchema.parse({}),
  });
  return data;
}

export async function confirmTotp(code: string, accessTokens?: AccessTokenChoice): Promise<void> {
  await send(`/api${authRoutes.totpConfirm}`, {
    method: "POST",
    json: totpConfirmRequestSchema.parse({ code, accessTokens }),
  });
}

export async function stepUp(code: string, signal?: AbortSignal): Promise<void> {
  await send(`/api${authRoutes.mfaStepUp}`, {
    method: "POST",
    signal,
    json: mfaCodeRequestSchema.parse({ code }),
  });
}

export async function removeTotp(proof: MfaProof, accessTokens?: AccessTokenChoice): Promise<void> {
  await send(`/api${authRoutes.totp}`, {
    method: "DELETE",
    json: factorRemovalRequestSchema.parse({ ...factorProof(proof), accessTokens }),
  });
}

export async function generateRecoveryCodes(proof: MfaProof): Promise<string[]> {
  const { data } = await apiFetch(`/api${authRoutes.recoveryCodes}`, recoveryCodesBodySchema, {
    method: "POST",
    json: mfaCodeRequestSchema.parse(factorProof(proof)),
  });
  return data.codes;
}

export async function clearRecoveryCodes(proof: MfaProof): Promise<void> {
  await send(`/api${authRoutes.recoveryCodes}`, {
    method: "DELETE",
    json: mfaCodeRequestSchema.parse(factorProof(proof)),
  });
}
