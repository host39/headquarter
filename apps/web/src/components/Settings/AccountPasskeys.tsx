import type { AccessTokenChoice, PasskeyResponse } from "@rsauth/contracts";
import { ApiError, describe } from "@web/api/client";
import { confirmPassword } from "@web/auth/account";
import { requireMfaSession, stepUp } from "@web/auth/mfa";
import { registerPasskey, removePasskey, renamePasskey } from "@web/auth/passkey-settings";
import { securityKeyProof, securityKeyStepUp, supportsPasskeys } from "@web/auth/webauthn";
import { Button } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Field, Setting } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { FactorButtons, FactorCode, FactorImpact } from "@web/components/Settings/MfaFields";
import { notify } from "@web/components/Shell/Notices";
import { useAsync } from "@web/hooks/useAsync";
import type { useFetch } from "@web/hooks/useFetch";
import { type FC, useEffect, useRef, useState } from "react";

type Operation =
  { kind: "add"; signIn: boolean } | { kind: "rename" | "remove"; credential: PasskeyResponse };

type AccountPasskeysProps = {
  session: string;
  username: string;
  signIn: boolean;
  chooseTokens: boolean;
  canUseCode: boolean;
  keys: ReturnType<typeof useFetch<PasskeyResponse[] | null>>;
  onSaved: () => void;
};

export const AccountPasskeys: FC<AccountPasskeysProps> = ({
  session,
  username,
  signIn,
  chooseTokens,
  canUseCode,
  keys,
  onSaved,
}) => {
  const [operation, setOperation] = useState<Operation>();
  const supported = supportsPasskeys();
  if (keys.data === null || (keys.isPending && !signIn)) return null;
  const canUseKey = supported && Boolean(keys.data?.length);

  return (
    <>
      <Card title="Passkeys And Security Keys" padded className="max-w-2xl">
        {keys.isError ? (
          <div className="my-2 flex flex-wrap items-center gap-2">
            <Problem text={describe(keys.error)} />
            <Button small onClick={() => void keys.reload()}>
              Try Again
            </Button>
          </div>
        ) : keys.data ? (
          <>
            {signIn && (
              <Setting name="Passkeys" note="Sign in with a device or password manager.">
                {supported && (
                  <Button
                    small
                    disabled={keys.isFetching}
                    onClick={() => setOperation({ kind: "add", signIn: true })}
                  >
                    Add Passkey
                  </Button>
                )}
              </Setting>
            )}
            <Setting name="Security Keys" note="Verify an additional sign-in step.">
              {supported && (
                <Button
                  small
                  disabled={keys.isFetching}
                  onClick={() => setOperation({ kind: "add", signIn: false })}
                >
                  Add Security Key
                </Button>
              )}
            </Setting>
            <BrowserHelp supported={supported} />
            {keys.data.length === 0 && (
              <p className="my-2 text-sm text-muted">
                {signIn
                  ? "No passkeys or security keys registered."
                  : "No security keys registered."}
              </p>
            )}
            <PasskeyRows keys={keys.data} refreshing={keys.isFetching} onSelect={setOperation} />
          </>
        ) : (
          <p role="status" className="my-2 text-sm text-muted">
            Loading Passkeys And Security Keys…
          </p>
        )}
      </Card>
      {operation && (
        <PasskeyDialog
          operation={operation}
          session={session}
          username={username}
          chooseTokens={chooseTokens}
          canUseCode={canUseCode}
          canUseKey={canUseKey}
          onClose={() => setOperation(undefined)}
          onSaved={() => {
            setOperation(undefined);
            onSaved();
          }}
        />
      )}
    </>
  );
};

const BrowserHelp: FC<{ supported: boolean }> = ({ supported }) =>
  supported ? null : (
    <p className="my-2 text-sm text-muted">
      Use a browser with WebAuthn support to add a credential.
    </p>
  );

const PasskeyRows: FC<{
  keys: PasskeyResponse[];
  refreshing: boolean;
  onSelect: (operation: Operation) => void;
}> = ({ keys, refreshing, onSelect }) => (
  <ul aria-label="Registered Passkeys And Security Keys">
    {keys.map((credential) => (
      <li className="list-row flex-wrap justify-between" key={credential.id}>
        <span className="min-w-0 flex-1 break-words">
          <span className="block font-medium">{credential.label}</span>
          <span className="block text-[13px] text-muted">
            {credential.signIn ? "Sign-In Passkey" : "Two-Factor Security Key"}
          </span>
        </span>
        <span className="flex flex-wrap gap-2">
          <Button
            small
            aria-label={`Rename ${credential.label}`}
            disabled={refreshing}
            onClick={() => onSelect({ kind: "rename", credential })}
          >
            Rename
          </Button>
          <Button
            small
            aria-label={`Remove ${credential.label}`}
            disabled={refreshing}
            onClick={() => onSelect({ kind: "remove", credential })}
          >
            Remove
          </Button>
        </span>
      </li>
    ))}
  </ul>
);

type Stage = "change" | "password" | "stepUp";

function initialLabel(operation: Operation) {
  return operation.kind === "rename" ? operation.credential.label : "";
}

function credentialKind(operation: Operation) {
  const signIn = operation.kind === "add" ? operation.signIn : operation.credential.signIn;
  return signIn ? "Passkey" : "Security Key";
}

const APPROVAL_LABELS = {
  change: undefined,
  password: "Confirm Password",
  stepUp: "Confirm Code",
};

const ACTION_LABELS = {
  add: "Add",
  remove: "Remove",
  rename: "Rename",
};

const SAVED_LABELS = {
  add: "Added. Save recovery codes if you need a backup.",
  remove: "Removed",
  rename: "Renamed",
};

function nextStage(error: unknown, stage: Stage): Stage {
  if (!(error instanceof ApiError)) throw error;
  if (error.code === "REAUTH_REQUIRED" && stage !== "password") return "password";
  if (error.code === "STEP_UP_REQUIRED" && stage !== "stepUp") return "stepUp";
  throw error;
}

type PasskeyDialogProps = Pick<
  AccountPasskeysProps,
  "session" | "username" | "chooseTokens" | "canUseCode" | "onSaved"
> & {
  operation: Operation;
  canUseKey: boolean;
  onClose: () => void;
};

const PasskeyDialog: FC<PasskeyDialogProps> = ({
  operation,
  session,
  username,
  chooseTokens,
  canUseCode,
  canUseKey,
  onClose,
  onSaved,
}) => {
  const [stage, setStage] = useState<Stage>("change");
  const [label, setLabel] = useState(() => initialLabel(operation));
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [choice, setChoice] = useState<AccessTokenChoice | "">("");
  const active = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => active.current?.abort(), []);
  const { busy, problem, run } = useAsync();
  const removing = operation.kind === "remove";
  const kind = credentialKind(operation);
  const title = `${ACTION_LABELS[operation.kind]} ${kind}`;
  const changesAccess = stage === "change" && operation.kind !== "rename";
  const requiresChoice = changesAccess && chooseTokens;
  const requiresProof = stage === "stepUp" || (stage === "change" && removing);

  const blocked = requiresChoice && !choice;
  const showKey = requiresProof && canUseKey;
  const showCode = requiresProof && canUseCode;
  const showSubmit = !requiresProof || canUseCode;
  const submitLabel = APPROVAL_LABELS[stage] ?? title;
  const submitVariant = removing && stage === "change" ? "danger" : "primary";
  const unavailable = !showSubmit && !showKey;

  async function approve(useKey: boolean, signal: AbortSignal) {
    if (stage === "password") {
      setPassword("");
      await confirmPassword(username, password);
    }
    if (stage === "stepUp") {
      setCode("");
      await (useKey ? securityKeyStepUp(signal) : stepUp(code, signal));
    }
    requireMfaSession(session);
    signal.throwIfAborted();
  }

  async function save(useKey: boolean, signal: AbortSignal) {
    const accessTokens = (chooseTokens && choice) || undefined;
    switch (operation.kind) {
      case "add":
        return registerPasskey(session, { label, passkey: operation.signIn, accessTokens }, signal);
      case "remove": {
        setCode("");
        const proof = useKey ? await securityKeyProof(signal) : code;
        return removePasskey(session, operation.credential.id, proof, accessTokens, signal);
      }
      case "rename":
        return renamePasskey(session, operation.credential.id, label, signal);
    }
  }

  const submit = (useKey: boolean) => {
    if (blocked || !(useKey ? showKey : showSubmit)) return;
    void run(async () => {
      active.current = new AbortController();
      const { signal } = active.current;
      requireMfaSession(session);
      await approve(useKey, signal);
      if (stage === "stepUp" && removing) {
        setStage("change");
        return;
      }

      try {
        await save(useKey, signal);
      } catch (error) {
        signal.throwIfAborted();
        setStage(nextStage(error, stage));
        return;
      }
      requireMfaSession(session);
      signal.throwIfAborted();
      notify(`${kind} ${SAVED_LABELS[operation.kind]}`);
      onSaved();
    });
  };

  return (
    <Dialog
      key={stage}
      title={title}
      onClose={() => {
        if (!busy) onClose();
      }}
      onSubmit={() => submit(false)}
      footer={
        <FactorButtons
          busy={busy}
          blocked={blocked}
          showKey={showKey}
          showSubmit={showSubmit}
          submitLabel={submitLabel}
          variant={submitVariant}
          onKey={() => submit(true)}
          onClose={onClose}
        />
      }
    >
      <div className="flex flex-col gap-4">
        <PasskeyFields
          operation={operation}
          stage={stage}
          label={label}
          password={password}
          onLabel={setLabel}
          onPassword={setPassword}
        />
        {changesAccess && (
          <FactorImpact chooseTokens={chooseTokens} choice={choice} onChange={setChoice} />
        )}
        {showCode && <FactorCode value={code} onChange={setCode} />}
        {unavailable && (
          <p>Use a browser that supports WebAuthn to confirm with a registered credential.</p>
        )}
        <Problem text={problem} />
      </div>
    </Dialog>
  );
};

const PasskeyFields: FC<{
  operation: Operation;
  stage: Stage;
  label: string;
  password: string;
  onLabel: (label: string) => void;
  onPassword: (password: string) => void;
}> = ({ operation, stage, label, password, onLabel, onPassword }) => {
  if (stage === "password") {
    return (
      <Field
        label="Current Password"
        type="password"
        autoComplete="current-password"
        required
        value={password}
        onChange={(event) => onPassword(event.currentTarget.value)}
      />
    );
  }
  if (stage === "stepUp") {
    return (
      <p>
        Confirm two-factor sign-in to continue.
        {operation.kind === "remove" &&
          " You’ll need a fresh confirmation to remove this credential."}
      </p>
    );
  }
  if (operation.kind === "remove") {
    return (
      <p>
        Remove “{operation.credential.label}”? Use a factor you still have. Removing your last
        second factor also deletes your recovery codes.
      </p>
    );
  }
  return (
    <Field
      label="Name"
      required
      value={label}
      maxLength={64}
      onChange={(event) => onLabel(event.currentTarget.value)}
    />
  );
};
