import type { AppPinEnvelopeDto, AppPinPreferenceDto } from "@headquarter/contracts";
import type { AppPinsApi } from "@web/api/app-pins";
import { ApiError } from "@web/api/client";
import { openPins, samePins, sealPins } from "@web/features/app-pins/envelope";
import { canRotate, PinVault, type ReadyVault } from "@web/features/app-pins/vault";
import { readItem, writeItem } from "@web/storage";

export type PinsView =
  | { kind: "loading" }
  | { kind: "legacy" | "staged"; pins: string[] }
  | { kind: "ready"; revision: number; pins: string[]; canRotate: boolean }
  | { kind: "locked" }
  | { kind: "error"; error: unknown };

const conflict = (error: unknown) => error instanceof ApiError && error.status === 409;

function hasEnvelope(preference: AppPinPreferenceDto): preference is AppPinPreferenceDto & {
  envelope: AppPinEnvelopeDto;
} {
  return preference.envelope !== null;
}

function identical(a: AppPinEnvelopeDto, b: AppPinEnvelopeDto) {
  return a.version === b.version && a.epoch === b.epoch && a.kid === b.kid && a.sealed === b.sealed;
}

export class PinSession {
  private operation: Promise<unknown> | undefined;
  private readonly vault: PinVault;
  private readonly revisionPlace: string;

  constructor(
    private readonly api: AppPinsApi,
    origin: string,
    private readonly account: string,
    private readonly active: () => void,
    private readonly publish: (view: PinsView) => void
  ) {
    this.vault = new PinVault(api, origin, account, active);
    this.revisionPlace = `headquarter.app-pins.revision.${account}`;
  }

  close() {
    this.vault.drop();
  }

  private async preference(): Promise<AppPinPreferenceDto> {
    this.active();
    const preference = await this.api.preference();
    this.active();
    this.checkRevision(preference.revision, preference.encrypted);
    return preference;
  }

  private checkRevision(revision: number, encrypted: boolean) {
    const remembered = readItem(this.revisionPlace);
    if (remembered !== null && (!encrypted || revision < Number(remembered))) {
      throw new Error("The hub returned an older pin preference. Encrypted pins are unavailable.");
    }
  }

  private decode(preference: AppPinPreferenceDto, { module, keys, header, retired }: ReadyVault) {
    this.checkRevision(preference.revision, preference.encrypted);
    if (!hasEnvelope(preference)) throw new Error("The encrypted pin preference is missing.");
    const pins = openPins(
      module,
      keys,
      header,
      retired,
      this.account,
      preference.revision,
      preference.envelope
    );
    return pins;
  }

  private async rememberRevision(revision: number) {
    const remember = () => {
      this.active();
      const previous = readItem(this.revisionPlace);
      if (previous === null || revision > Number(previous)) {
        writeItem(this.revisionPlace, String(revision));
      }
    };
    // Two tabs may finish decrypting different revisions at the same time.
    if (globalThis.navigator?.locks) {
      await navigator.locks.request(this.revisionPlace, remember);
    } else {
      remember();
    }
  }

  private async load(): Promise<PinsView> {
    const preference = await this.preference();
    if (!preference.encrypted) {
      return { kind: hasEnvelope(preference) ? "staged" : "legacy", pins: preference.legacyPins };
    }
    const { state, ready } = await this.vault.inspect();
    if (!state.header) throw new Error("The vault for your encrypted app pins could not be found.");
    if (!ready) return { kind: "locked" };
    const pins = this.decode(preference, ready);
    let revision = preference.revision;
    if (preference.envelope?.kid !== ready.header.kid) {
      // A different browser may have rotated and lost the reply before it could reseal.
      revision = await this.save(preference, ready, pins);
    }
    this.active();
    await this.rememberRevision(revision);
    return { kind: "ready", revision, pins, canRotate: canRotate(ready.header) };
  }

  private async updateView() {
    try {
      const view = await this.retry(() => this.load());
      this.active();
      if (view.kind === "ready") this.checkRevision(view.revision, true);
      this.publish(view);
    } catch (error) {
      this.active();
      this.publish({ kind: "error", error });
    }
  }

  private run<T>(action: () => Promise<T>): Promise<T> {
    const previous = this.operation;
    const task = (async () => {
      await previous?.catch(() => undefined);
      this.active();
      return action();
    })();
    this.operation = task;
    void task
      .finally(() => {
        if (this.operation === task) this.operation = undefined;
      })
      .catch(() => undefined);
    return task;
  }

  refresh() {
    if (!this.operation) void this.run(() => this.updateView()).catch(() => undefined);
  }

  private change<T>(action: () => Promise<T>) {
    return this.run(async () => {
      try {
        return await action();
      } finally {
        await this.updateView();
      }
    });
  }

  async start() {
    return this.change(async () => {
      const { state, ready } = await this.vault.inspect();
      if (ready) {
        await this.migrate(ready);
        return { kind: "done" } as const;
      }
      if (state.header) return { kind: "unlock" } as const;
      if (state.retired.length) {
        throw new Error("A previous vault was reset. App pins cannot create a replacement vault.");
      }
      return { kind: "create", recovery: await this.vault.newRecoveryKey() } as const;
    });
  }

  enable(recovery: string) {
    return this.change(async () => {
      const { state, ready } = await this.vault.inspect();
      const unlocked =
        ready ??
        (state.header
          ? await this.vault.unlock(recovery)
          : await this.vault.create(state, recovery));
      await this.migrate(unlocked);
    });
  }

  unlock(recovery: string, enable: boolean) {
    return this.change(async () => {
      const unlocked = await this.vault.unlock(recovery);
      if (enable) await this.migrate(unlocked);
    });
  }

  newRecoveryKey() {
    return this.run(() => this.vault.newRecoveryKey());
  }

  rotate(recovery: string) {
    return this.change(async () => {
      const preference = await this.preference();
      if (!preference.encrypted)
        throw new Error("Finish encrypting your app pins before rotating the vault key.");
      const { ready } = await this.vault.inspect();
      if (!ready) throw new Error("Unlock your pinned apps before rotating the vault key.");
      // Open the existing preference first, while the key and recovery method still work.
      this.decode(preference, ready);
      await this.vault.rotate(ready, recovery);
      // The refresh reads the latest revision and reseals it if it still uses a previous key.
    });
  }

  setPinned(key: string, pinned: boolean) {
    return this.change(() =>
      this.retry(async () => {
        const preference = await this.preference();
        if (!preference.encrypted) {
          if (hasEnvelope(preference))
            throw new Error("Finish encrypting your pinned apps before making changes.");
          await this.api.pin(key, pinned);
          return;
        }
        const { ready } = await this.vault.inspect();
        if (!ready) throw new Error("Unlock your pinned apps before making changes.");
        const pins = new Set(this.decode(preference, ready));
        if (pinned) pins.add(key);
        else pins.delete(key);
        await this.save(preference, ready, [...pins]);
      })
    );
  }

  private async save(
    preference: AppPinPreferenceDto,
    { module, keys, header }: ReadyVault,
    pins: string[]
  ) {
    const revision = preference.revision + 1;
    const envelope = sealPins(module, keys, header.epoch, this.account, revision, pins);
    this.active();
    try {
      const received = await this.api.save(preference.revision, preference.encrypted, envelope);
      if (received === revision) return revision;
      throw new Error("The saved pin preference has an unexpected revision.");
    } catch (error) {
      const saved = await this.preference().catch(() => {
        throw error;
      });
      if (
        saved.revision === revision &&
        hasEnvelope(saved) &&
        identical(saved.envelope, envelope)
      ) {
        return revision;
      }
      throw error;
    }
  }

  private migrate(unlocked: ReadyVault) {
    return this.retry(async () => {
      const preference = await this.preference();
      if (preference.encrypted) return;
      const { ready } = await this.vault.inspect();
      if (!ready || ready.header.kid !== unlocked.header.kid) {
        throw new Error("The vault changed. Unlock with the latest recovery key and try again.");
      }
      this.checkRevision(preference.revision, preference.encrypted);
      const revision = this.canReuseStage(preference, ready)
        ? preference.revision
        : await this.save(preference, ready, preference.legacyPins);
      await this.finishMigration(revision, ready);
    });
  }

  private canReuseStage(preference: AppPinPreferenceDto, ready: ReadyVault) {
    const { envelope } = preference;
    if (envelope?.kid !== ready.header.kid || envelope.epoch !== ready.header.epoch) return false;
    try {
      return samePins(this.decode(preference, ready), preference.legacyPins);
    } catch {
      // A damaged stage has no authority over the legacy pins.
      return false;
    }
  }

  private async finishMigration(revision: number, ready: ReadyVault) {
    // Only a read-back at the exact revision with matching plaintext can clear the legacy copy.
    const saved = await this.preference();
    if (saved.encrypted) return;
    if (saved.revision !== revision || !hasEnvelope(saved)) {
      throw new ApiError("Your app pins changed. Try again.", 409);
    }
    if (!samePins(this.decode(saved, ready), saved.legacyPins)) {
      throw new Error(
        "The saved preference does not match your app pins. The original pins are still available."
      );
    }
    this.active();
    try {
      await this.api.confirm(revision);
    } catch (error) {
      const confirmed = await this.preference().catch(() => {
        throw error;
      });
      if (!confirmed.encrypted) throw error;
    }
    // Confirmation succeeded even when the subsequent refresh is interrupted.
    await this.rememberRevision(revision);
  }

  private async retry<T>(action: () => Promise<T>) {
    try {
      return await action();
    } catch (error) {
      if (!conflict(error)) throw error;
      return action();
    }
  }
}
