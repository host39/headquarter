import {
  type AppPinEnvelopeDto,
  appPinPreferenceSchema,
  appPinRevisionSchema,
  detailsResponseSchema,
} from "@headquarter/contracts";
import {
  authRoutes,
  sharingBodySchema,
  type VaultResponse,
  vaultBodySchema,
  vaultNextBodySchema,
  vaultRetiredListBodySchema,
  vaultRetiredPageSize,
} from "@rsauth/contracts";
import type { NewVault, RetiredKey, Rotation } from "@rsauth/vault";
import { pinApp } from "@web/api/apps";
import { ApiError, apiFetch, send, withQuery } from "@web/api/client";

const preferencePath = "/api/v1/app-pin-preference";
const preferenceBody = detailsResponseSchema(appPinPreferenceSchema);
const revisionBody = detailsResponseSchema(appPinRevisionSchema);

/** Keeps every request in a flow attached to the session that began it. */
export function appPinsApi(session: string, signal: AbortSignal) {
  const request = { session, signal };
  const mutation = (method: "PUT" | "POST", json?: unknown) => ({ ...request, method, json });
  return {
    async preference() {
      return (await apiFetch(preferencePath, preferenceBody, request)).data;
    },
    pin: (key: string, pinned: boolean) => pinApp(key, pinned, request),
    async save(revision: number, encrypted: boolean, envelope: AppPinEnvelopeDto) {
      return (
        await apiFetch(
          preferencePath,
          revisionBody,
          mutation("PUT", {
            revision,
            encrypted,
            envelope,
          })
        )
      ).data.revision;
    },
    async confirm(revision: number) {
      await send(`${preferencePath}/confirm`, mutation("POST", { revision }));
    },
    async header(): Promise<VaultResponse | null> {
      try {
        return (await apiFetch(`/api${authRoutes.vault}`, vaultBodySchema, request)).data;
      } catch (error) {
        if (error instanceof ApiError && error.code === "VAULT_MISSING") return null;
        throw error;
      }
    },
    async retired(): Promise<RetiredKey[]> {
      const keys: RetiredKey[] = [];
      let after = 0;
      for (;;) {
        const { items } = await apiFetch(
          withQuery(`/api${authRoutes.vaultRetired}`, { after }),
          vaultRetiredListBodySchema,
          request
        );
        keys.push(...items);
        if (items.length < vaultRetiredPageSize) return keys;
        const last = items.at(-1)?.epoch ?? 0;
        if (last <= after) throw new Error("The vault key history could not be verified.");
        after = last;
      }
    },
    async nextEpoch() {
      return (await apiFetch(`/api${authRoutes.vaultNext}`, vaultNextBodySchema, request)).data
        .epoch;
    },
    async create(vault: NewVault) {
      return (await apiFetch(`/api${authRoutes.vault}`, vaultBodySchema, mutation("POST", vault)))
        .data;
    },
    async used(id: string) {
      await send(`/api${authRoutes.vaultSlotUsed(id)}`, mutation("POST"));
    },
    async sharing() {
      return (await apiFetch(`/api${authRoutes.sharing}`, sharingBodySchema, request)).data;
    },
    async rotate(rotation: Rotation) {
      return (
        await apiFetch(`/api${authRoutes.rotateVault}`, vaultBodySchema, mutation("POST", rotation))
      ).data;
    },
  };
}

export type AppPinsApi = ReturnType<typeof appPinsApi>;
