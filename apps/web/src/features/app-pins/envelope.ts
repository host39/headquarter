import type { AppDto, AppPinEnvelopeDto } from "@headquarter/contracts";
import type * as Vault from "@rsauth/vault";

const LABEL = "headquarter/app-pin-preference/v1";
const KIND = "app-pins";
const recordId = (account: string, revision: number) => JSON.stringify([account, revision]);

export function sealPins(
  vault: typeof Vault,
  keys: Vault.Keys,
  epoch: number,
  account: string,
  revision: number,
  pins: readonly string[]
): AppPinEnvelopeDto {
  return {
    version: 1,
    epoch,
    ...vault.sealValue(keys, LABEL, KIND, recordId(account, revision), [...pins].sort()),
  };
}

export function openPins(
  vault: typeof Vault,
  keys: Vault.Keys,
  header: Vault.Header,
  retired: Vault.RetiredKey[],
  account: string,
  revision: number,
  envelope: AppPinEnvelopeDto
): string[] {
  if (
    envelope.version !== 1 ||
    envelope.epoch > header.epoch ||
    (envelope.kid !== header.kid && envelope.epoch === header.epoch)
  ) {
    throw new Error("The encrypted pin preference uses an unexpected vault version.");
  }
  let key = keys;
  for (let found = 0; vault.keyId(key) !== envelope.kid; found += 1) {
    const previous = retired.find(({ nextKid }) => nextKid === vault.keyId(key));
    if (!previous || found >= retired.length || envelope.epoch > previous.epoch) {
      throw new Error("The vault key needed for these pins could not be verified.");
    }
    key = vault.openRetired(key, previous);
  }
  const value = vault.openValue(key, LABEL, KIND, recordId(account, revision), envelope);
  if (!Array.isArray(value) || !value.every((pin): pin is string => typeof pin === "string")) {
    throw new Error("The encrypted pin preference has an invalid format.");
  }
  return value;
}

/** Pass the authorized catalogue only. A decrypted key can mark a tile without adding one. */
export function markPinned(apps: AppDto[], pins: readonly string[]): AppDto[] {
  const pinned = new Set(pins);
  return apps.map((app) => ({ ...app, pinned: pinned.has(app.key) }));
}

export function samePins(first: string[], second: string[]): boolean {
  const pins = new Set(first);
  return (
    first.length === second.length &&
    pins.size === new Set(second).size &&
    second.every((pin) => pins.has(pin))
  );
}
