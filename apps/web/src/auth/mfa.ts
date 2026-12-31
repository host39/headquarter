import {
  type AccessTokenChoice,
  authRoutes,
  factorRemovalRequestSchema,
  mfaCodeRequestSchema,
  recoveryCodesBodySchema,
  totpBeginRequestSchema,
  totpConfirmRequestSchema,
  totpSetupBodySchema,
} from "@rsauth/contracts";
import { apiFetch, send } from "@web/api/client";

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

export async function stepUp(code: string): Promise<void> {
  await send(`/api${authRoutes.mfaStepUp}`, {
    method: "POST",
    json: mfaCodeRequestSchema.parse({ code }),
  });
}

export async function removeTotp(code: string, accessTokens?: AccessTokenChoice): Promise<void> {
  await send(`/api${authRoutes.totp}`, {
    method: "DELETE",
    json: factorRemovalRequestSchema.parse({ code, accessTokens }),
  });
}

export async function generateRecoveryCodes(code: string): Promise<string[]> {
  const { data } = await apiFetch(`/api${authRoutes.recoveryCodes}`, recoveryCodesBodySchema, {
    method: "POST",
    json: mfaCodeRequestSchema.parse({ code }),
  });
  return data.codes;
}

export async function clearRecoveryCodes(code: string): Promise<void> {
  await send(`/api${authRoutes.recoveryCodes}`, {
    method: "DELETE",
    json: mfaCodeRequestSchema.parse({ code }),
  });
}
