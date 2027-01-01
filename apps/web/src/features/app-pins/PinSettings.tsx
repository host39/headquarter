import { describe } from "@web/api/client";
import { Button } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Field } from "@web/components/Form/Controls";
import { CopyText } from "@web/components/Form/CopyText";
import { Problem } from "@web/components/Form/Problem";
import { useAppPins } from "@web/features/app-pins/context";
import { type FC, useState } from "react";

type Operation =
  { kind: "unlock"; enable: boolean } | { kind: "create" | "rotate"; recovery: string };

export const PinSettings: FC = () => {
  const { session, view } = useAppPins();
  const [operation, setOperation] = useState<Operation>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>();

  const run = async (action: () => Promise<void>) => {
    if (busy) return;
    setError(undefined);
    setBusy(true);
    try {
      await action();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  };

  const enable = () =>
    run(async () => {
      if (!session) return;
      const next = await session.start();
      if (next.kind === "create") setOperation(next);
      if (next.kind === "unlock") setOperation({ kind: "unlock", enable: true });
    });

  const rotate = () =>
    run(async () => {
      if (session) setOperation({ kind: "rotate", recovery: await session.newRecoveryKey() });
    });

  const submit = (value: string) =>
    run(async () => {
      if (!session || !operation) return;
      switch (operation.kind) {
        case "unlock":
          await session.unlock(value, operation.enable);
          break;
        case "create":
          await session.enable(value);
          break;
        case "rotate":
          await session.rotate(value);
          break;
      }
      setOperation(undefined);
    });

  return (
    <Card title="App Pin Encryption" padded className="max-w-2xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        {view.kind === "loading" && (
          <p className="text-sm text-muted">Checking your pin preference…</p>
        )}
        {(view.kind === "legacy" || view.kind === "staged") && (
          <>
            <p className="max-w-sm text-sm text-muted">
              Keep the key to your personal app pins on your devices. You’ll need your recovery key
              to unlock them again.
            </p>
            <Button disabled={busy} onClick={() => void enable()}>
              {view.kind === "staged" ? "Finish Encryption" : "Enable End-to-End Encryption"}
            </Button>
          </>
        )}
        {view.kind === "locked" && (
          <>
            <p className="max-w-sm text-sm text-muted">
              Your app pins are encrypted and this browser is locked.
            </p>
            <Button
              disabled={busy}
              onClick={() => {
                setError(undefined);
                setOperation({ kind: "unlock", enable: false });
              }}
            >
              Unlock App Pins
            </Button>
          </>
        )}
        {view.kind === "ready" && (
          <>
            <p className="max-w-sm text-sm text-muted">
              Your app pins are encrypted and unlocked in this browser.
            </p>
            {view.canRotate ? (
              <Button disabled={busy} onClick={() => void rotate()}>
                Replace Recovery Key
              </Button>
            ) : (
              <p className="text-sm text-muted">
                Use the device that set up your vault’s other unlock methods to rotate its key.
              </p>
            )}
          </>
        )}
        {view.kind === "error" && (
          <>
            <Problem text={describe(view.error)} />
            <Button onClick={() => session?.refresh()}>Try Again</Button>
          </>
        )}
      </div>
      {!operation && error != null && <Problem text={describe(error)} />}
      {operation && (
        <RecoveryDialog
          operation={operation}
          busy={busy}
          error={error}
          onClose={() => {
            if (busy) return;
            setOperation(undefined);
            setError(undefined);
          }}
          submit={(value) => void submit(value)}
        />
      )}
    </Card>
  );
};

type RecoveryDialogProps = {
  operation: Operation;
  busy: boolean;
  error: unknown;
  onClose: () => void;
  submit: (value: string) => void;
};

const RecoveryDialog: FC<RecoveryDialogProps> = ({ operation, busy, error, onClose, submit }) => {
  const [typed, setTyped] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const unlocking = operation.kind === "unlock";
  const allowed = unlocking ? typed.trim().length > 0 : confirmed;
  return (
    <Dialog
      title={unlocking ? "Unlock App Pins" : "Save Your Recovery Key"}
      onClose={onClose}
      onSubmit={() => {
        if (allowed && !busy) submit(unlocking ? typed.trim() : operation.recovery);
      }}
      footer={
        <>
          <Button disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" disabled={!allowed || busy}>
            {unlocking
              ? "Unlock"
              : operation.kind === "rotate"
                ? "Replace Recovery Key"
                : "Encrypt App Pins"}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {unlocking ? (
          <>
            <p className="text-sm text-muted">
              Enter the recovery key you saved for your app pins. If you have an unlocked browser,
              open Account Settings there to replace the recovery key. If you lose your key and
              access to every unlocked browser, your encrypted pins cannot be recovered.
            </p>
            <Field
              label="Recovery Key"
              type="password"
              autoComplete="off"
              spellCheck={false}
              value={typed}
              onChange={(event) => setTyped(event.currentTarget.value)}
            />
          </>
        ) : (
          <>
            <p className="text-sm text-muted">
              Store this key somewhere you can reach from another device. Headquarter cannot show it
              again or recover your encrypted app pins without it.
            </p>
            {operation.kind === "rotate" && (
              <p className="text-sm text-muted">
                After you replace the key, use the new key to unlock other browsers.
              </p>
            )}
            <CopyText label="Recovery Key" text={operation.recovery} />
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(event) => setConfirmed(event.currentTarget.checked)}
              />
              I saved my recovery key.
            </label>
          </>
        )}
        {error != null && <Problem text={describe(error)} />}
      </div>
    </Dialog>
  );
};
