import type * as Vault from "@rsauth/vault";
import type { AppPinsApi } from "@web/api/app-pins";
import { readItem, writeItem } from "@web/storage";
import { z } from "zod";

export type ReadyVault = {
  module: typeof Vault;
  keys: Vault.Keys;
  header: Vault.Header;
  retired: Vault.RetiredKey[];
};

type VaultState = Omit<ReadyVault, "keys" | "header"> & {
  header: Vault.Header | null;
  memory: Vault.Memory;
};

const memorySchema = z.object({
  kid: z.string(),
  verifier: z.string(),
  epoch: z.number().int().positive(),
  access: z.enum(["end_to_end", "server"]),
});

async function load(): Promise<typeof Vault> {
  const vault = await import("@rsauth/vault");
  await vault.loadVault();
  return vault;
}

function readMemory(place: string): Vault.Memory {
  const raw = readItem(place);
  if (raw === null) return null;
  const parsed = memorySchema.safeParse(JSON.parse(raw));
  if (!parsed.success)
    throw new Error("This browser’s saved vault verification could not be read.");
  return parsed.data;
}

export function canRotate(vault: Vault.Header): boolean {
  return vault.slots.length === 1 && vault.slots[0]?.kind === "recovery_key";
}

/** Data keys live in this sign-in only. The persisted memory contains verification metadata. */
export class PinVault {
  private held: Vault.Keys | null = null;

  constructor(
    private readonly api: AppPinsApi,
    private readonly origin: string,
    private readonly account: string,
    private readonly active: () => void
  ) {}

  drop() {
    this.held = null;
  }

  private async state(): Promise<VaultState> {
    this.active();
    const [module, header, retired] = await Promise.all([
      load(),
      this.api.header(),
      this.api.retired(),
    ]);
    this.active();
    const memory = readMemory(module.memoryPlace(this.origin, this.account));
    return { module, header, retired, memory };
  }

  private check(state: VaultState, keys = this.held): ReadyVault | null {
    const { module, header, retired, memory } = state;
    this.active();
    let result: Vault.Standing;
    try {
      result = module.standing(keys, memory, header, retired);
    } catch (error) {
      if (module.isVaultError(error, "StartedOver")) {
        this.drop();
        throw new Error(
          "The previous vault was reset. This browser can no longer open its encrypted pins."
        );
      }
      throw new Error("This browser could not verify the vault or its key history.");
    }
    if (header?.slots.some(({ kind }) => kind === "server")) {
      throw new Error(
        "This vault has server access. App pin encryption needs a device-only vault."
      );
    }
    if (result.standing !== "ready" || !keys || !header) return null;
    writeItem(module.memoryPlace(this.origin, this.account), JSON.stringify(result.memory));
    this.held = keys;
    return { module, header, retired, keys };
  }

  async inspect() {
    const state = await this.state();
    const ready = this.check(state);
    return { state, ready };
  }

  async newRecoveryKey(): Promise<string> {
    const module = await load();
    this.active();
    return module.newRecoveryKey();
  }

  async create(state: VaultState, recovery: string): Promise<ReadyVault> {
    if (state.header || state.retired.length) {
      throw new Error(
        "A vault already exists or was reset. Use your existing recovery information."
      );
    }
    const { module, memory } = state;
    const epoch = Math.max(await this.api.nextEpoch(), (memory?.epoch ?? 0) + 1);
    this.active();
    const keys = module.generateKeys();
    const slot = module.recoverySlot(keys, module.newSlotId(), "Recovery key", recovery);
    const input = module.createVault(
      keys,
      module.generateIdentity(this.account),
      [slot],
      null,
      epoch
    );
    return this.commit(keys, () => this.api.create(input));
  }

  async unlock(recovery: string): Promise<ReadyVault> {
    const { state, ready } = await this.inspect();
    if (ready) return ready;
    const { module, header, memory } = state;
    if (!header)
      throw new Error("The vault could not be found. Try again from an unlocked browser.");
    for (const slot of header.slots.filter(({ kind }) => kind === "recovery_key")) {
      let keys: Vault.Keys;
      try {
        keys = module.open(
          header,
          slot.id,
          { kind: "recovery_key", recovery },
          memory?.epoch ?? null
        );
      } catch (error) {
        if (module.isVaultError(error, "WrongSecret")) continue;
        if (module.isVaultError(error, "RecoveryTypo")) {
          throw new Error(
            "Check the recovery key and try again. Include every group of characters."
          );
        }
        throw new Error("This browser could not verify the vault with that recovery key.");
      }
      const unlocked = this.check(state, keys);
      if (!unlocked) break;
      // Slot-use history is optional and cannot prevent unlocking.
      await this.api.used(slot.id).catch(() => undefined);
      this.active();
      return unlocked;
    }
    throw new Error(
      "That recovery key does not open this vault. Use the latest saved recovery key."
    );
  }

  async rotate({ module, keys, header }: ReadyVault, recovery: string) {
    if (!canRotate(header)) {
      throw new Error(
        "Use the device that set up your vault’s other unlock methods to rotate its key."
      );
    }
    const sharing = await this.api.sharing();
    this.active();
    const next = module.generateKeys();
    const slot = module.recoverySlot(next, module.newSlotId(), "Recovery key", recovery);
    const state = {
      ...module.openSharing(sharing, keys, this.account, 0, "end_to_end"),
      revision: sharing.revision,
    };
    const { rotation } = module.rotate({
      next,
      current: keys,
      header,
      slots: [slot],
      seen: header.epoch,
      state,
      server: null,
    });
    // The following read checks the accepted header and the authenticated retired-key link.
    await this.commit(next, () => this.api.rotate(rotation));
  }

  private async commit(keys: Vault.Keys, save: () => Promise<Vault.Header>): Promise<ReadyVault> {
    try {
      await save();
    } catch (error) {
      // The write may have succeeded before the answer was lost.
      const state = await this.state().catch(() => {
        throw error;
      });
      const ready = this.check(state, keys);
      if (ready) return ready;
      throw error;
    }
    const state = await this.state();
    const ready = this.check(state, keys);
    if (!ready) {
      throw new Error(
        "The vault changed during this request. Use the most recently saved recovery key."
      );
    }
    return ready;
  }
}
