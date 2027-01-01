import { readFile } from "node:fs/promises";
import type { AppDto } from "@headquarter/contracts";
import * as vault from "@rsauth/vault";
import { beforeAll, expect, test } from "@rstest/core";
import { markPinned, openPins, samePins, sealPins } from "@web/features/app-pins/envelope";

beforeAll(async () => {
  const wasm = await readFile("../../target/rsauth-vault/pkg/rsauth_vault_wasm_bg.wasm");
  await vault.loadVault(new Response(wasm, { headers: { "Content-Type": "application/wasm" } }));
});

test("seals one account’s app pins for the stored revision", () => {
  const account = "d08e3402-6277-4e51-95f5-b66f309b2657";
  const keys = vault.generateKeys();
  const slot = vault.recoverySlot(keys, vault.newSlotId(), "Recovery key", vault.newRecoveryKey());
  const header = vault.createVault(keys, vault.generateIdentity(account), [slot], null, 1);
  const envelope = sealPins(vault, keys, header.epoch, account, 3, ["mail", "docs"]);

  expect(openPins(vault, keys, header, [], account, 3, envelope)).toEqual(["docs", "mail"]);
  expect(() => openPins(vault, keys, header, [], account, 4, envelope)).toThrow();
  expect(() => openPins(vault, keys, header, [], "another-account", 3, envelope)).toThrow();
});

test("decrypted keys can only mark apps in the authorized catalogue", () => {
  // App metadata comes from the catalogue. Pin filtering uses only its key and pinned flag.
  const allowed = [
    { key: "docs", pinned: false },
    { key: "mail", pinned: true },
  ] as AppDto[];
  expect(markPinned(allowed, ["docs", "restricted"])).toEqual([
    { key: "docs", pinned: true },
    { key: "mail", pinned: false },
  ]);
  expect(samePins(["mail", "docs"], ["docs", "mail"])).toBe(true);
  expect(samePins(["mail", "docs"], ["mail", "mail"])).toBe(false);
});
