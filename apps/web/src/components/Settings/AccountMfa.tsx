import type { AccessTokenChoice, MfaSummaryResponse, TotpSetupResponse } from "@rsauth/contracts";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, describe } from "@web/api/client";
import { confirmPassword, fetchSetup } from "@web/auth/account";
import {
  beginTotp,
  clearRecoveryCodes,
  confirmTotp,
  generateRecoveryCodes,
  type MfaProof,
  removeTotp,
  requireMfaSession,
  stepUp,
} from "@web/auth/mfa";
import { fetchPasskeys } from "@web/auth/passkey-settings";
import { useToken, useUser } from "@web/auth/session";
import { securityKeyProof, securityKeyStepUp, supportsPasskeys } from "@web/auth/webauthn";
import { Button } from "@web/components/Button/Button";
import { Card, Fact } from "@web/components/Card/Card";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Field } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { AccountPasskeys } from "@web/components/Settings/AccountPasskeys";
import {
  AuthenticatorSetup,
  FactorButtons,
  FactorCode,
  FactorImpact,
} from "@web/components/Settings/MfaFields";
import { notify } from "@web/components/Shell/Notices";
import { useAsync } from "@web/hooks/useAsync";
import { download, fileName } from "@web/lib/download";
import { type FC, useState } from "react";

const ACTIONS = {
  generate: "Generate Recovery Codes",
  clear: "Delete Recovery Codes",
  remove: "Remove Authenticator",
};

const CHANGE_NOTES = {
  generate: "Generating recovery codes replaces every previous code.",
  clear: "All unused recovery codes will stop working.",
  remove:
    "Removing your authenticator also deletes your recovery codes if no other factor remains.",
};

type Change = keyof typeof ACTIONS;
type ProofOptions = {
  canUseCode: boolean;
  canUseKey: boolean;
};

type DialogProps = ProofOptions & {
  session: string;
  chooseTokens: boolean;
  onClose: () => void;
};

type MfaAction = Change | "enroll" | "firstCodes" | "stepUp";

export const AccountMfa: FC = () => {
  const { mfa, username } = useUser();
  const session = useToken();

  if (!mfa || !session) return null;
  return <MfaCard key={session} session={session} username={username} mfa={mfa} />;
};

const MfaCard: FC<{ session: string; username: string; mfa: MfaSummaryResponse }> = ({
  session,
  username,
  mfa,
}) => {
  const settings = useQuery({ queryKey: ["setup"], queryFn: fetchSetup });
  const signIn = settings.data?.methods.includes("passkey") ?? false;
  const keys = useQuery({
    queryKey: ["passkeys", session, signIn],
    queryFn: ({ signal }) => fetchPasskeys(session, signIn, signal),
    enabled: settings.isSuccess,
    retry: false,
  });
  const refresh = useMfaRefresh();
  const [action, setAction] = useState<MfaAction>();

  const authenticator = mfa.factors.includes("totp");
  const chooseTokens = settings.data?.accessTokenChoice;
  const close = () => setAction(undefined);
  const canUseCode = authenticator || mfa.recoveryCodes > 0;
  const hasRegisteredKeys = keys.isSuccess && Boolean(keys.data?.length);
  const canUseKey = hasRegisteredKeys && supportsPasskeys();
  const canRemove = authenticator && canRemoveTotp(mfa, hasRegisteredKeys);
  const proofOptions = { canUseCode, canUseKey };
  const canProve = canUseCode || canUseKey;

  return (
    <>
      <Card title="Two-Factor Sign-In" padded className="max-w-2xl">
        <Fact name="Authenticator App">{authenticator ? "Set Up" : "Not Set Up"}</Fact>
        <Fact name="Unused Recovery Codes">{mfa.recoveryCodes}</Fact>
        {mfa.required && (
          <p className="mt-3 text-sm text-muted">Your role requires two-factor sign-in.</p>
        )}
        <div className="my-2 flex flex-wrap gap-2">
          {settings.isError && (
            <>
              <Problem text={describe(settings.error)} />
              <Button onClick={() => void settings.refetch()}>Try Again</Button>
            </>
          )}
          <MfaChoices
            authenticator={authenticator}
            canChangeFactors={chooseTokens !== undefined}
            canProve={canProve}
            hasRecoveryCodes={mfa.recoveryCodes > 0}
            canRemove={canRemove}
            onAction={setAction}
          />
        </div>
      </Card>
      {chooseTokens !== undefined && (
        <AccountPasskeys
          session={session}
          username={username}
          signIn={signIn}
          chooseTokens={chooseTokens}
          canUseCode={canUseCode}
          keys={keys}
          onSaved={() => {
            refresh();
            void keys.refetch();
          }}
        />
      )}
      {action === "enroll" && chooseTokens !== undefined && (
        <EnrollDialog
          username={username}
          session={session}
          chooseTokens={chooseTokens}
          {...proofOptions}
          onClose={close}
          onEnrolled={() => setAction("firstCodes")}
        />
      )}
      {action === "stepUp" && <StepUpDialog session={session} {...proofOptions} onClose={close} />}
      {action && action !== "enroll" && action !== "stepUp" && (
        <ChangeDialog
          action={action === "firstCodes" ? "generate" : action}
          justEnrolled={action === "firstCodes"}
          session={session}
          chooseTokens={chooseTokens ?? false}
          {...proofOptions}
          onClose={close}
        />
      )}
    </>
  );
};

function canRemoveTotp(mfa: MfaSummaryResponse, hasRegisteredKeys: boolean) {
  return (
    hasRegisteredKeys ||
    (!mfa.required && (!mfa.factors.includes("webauthn") || mfa.recoveryCodes > 0))
  );
}

const MfaChoices: FC<{
  authenticator: boolean;
  canChangeFactors: boolean;
  canProve: boolean;
  hasRecoveryCodes: boolean;
  canRemove: boolean;
  onAction: (action: MfaAction) => void;
}> = ({ authenticator, canChangeFactors, canProve, hasRecoveryCodes, canRemove, onAction }) => (
  <>
    {!authenticator && (
      <Button small disabled={!canChangeFactors} onClick={() => onAction("enroll")}>
        Set Up Authenticator
      </Button>
    )}
    {canProve && (
      <Button small onClick={() => onAction("generate")}>
        {ACTIONS.generate}
      </Button>
    )}
    {canProve && (
      <Button small onClick={() => onAction("stepUp")}>
        Confirm Two-Factor Sign-In
      </Button>
    )}
    {hasRecoveryCodes && (
      <Button small onClick={() => onAction("clear")}>
        {ACTIONS.clear}
      </Button>
    )}
    {canRemove && (
      <Button small disabled={!canChangeFactors} onClick={() => onAction("remove")}>
        {ACTIONS.remove}
      </Button>
    )}
  </>
);

const StepUpDialog: FC<ProofOptions & { session: string; onClose: () => void }> = ({
  session,
  canUseCode,
  canUseKey,
  onClose,
}) => {
  const [code, setCode] = useState("");
  const { busy, problem, run } = useAsync();
  const refresh = useMfaRefresh();
  const confirm = (useKey: boolean) =>
    void run(async () => {
      requireMfaSession(session);
      setCode("");
      await (useKey ? securityKeyStepUp() : stepUp(code));
      requireMfaSession(session);
      refresh();
      notify("Two-Factor Sign-In Confirmed");
      onClose();
    });
  return (
    <Dialog
      title="Confirm Two-Factor Sign-In"
      onClose={() => {
        if (!busy) onClose();
      }}
      onSubmit={() => confirm(false)}
      footer={
        <>
          {canUseKey && (
            <Button disabled={busy} onClick={() => confirm(true)}>
              Use Passkey Or Security Key
            </Button>
          )}
          {canUseCode && (
            <Button type="submit" variant="primary" disabled={busy}>
              Confirm Code
            </Button>
          )}
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <p>Confirm your identity before retrying a sensitive account action.</p>
        {canUseCode && <FactorCode value={code} onChange={setCode} />}
        <Problem text={problem} />
      </div>
    </Dialog>
  );
};

function useMfaRefresh() {
  const client = useQueryClient();
  return () => {
    void client.invalidateQueries({
      predicate: (query) => ["me", "sessions", "tokens"].includes(String(query.queryKey[0])),
    });
  };
}

const EnrollDialog: FC<DialogProps & { username: string; onEnrolled: () => void }> = ({
  username,
  session,
  chooseTokens,
  canUseCode,
  canUseKey,
  onClose,
  onEnrolled,
}) => {
  const { busy, problem, run } = useAsync();
  const refresh = useMfaRefresh();
  const [password, setPassword] = useState("");
  const [setup, setSetup] = useState<TotpSetupResponse>();
  const [stage, setStage] = useState<"password" | "stepUp" | "setup">("password");
  const [proof, setProof] = useState("");
  const [code, setCode] = useState("");
  const [choice, setChoice] = useState<AccessTokenChoice | "">("");
  const close = () => {
    if (!busy) onClose();
  };

  const openSetup = async () => {
    requireMfaSession(session);
    if (!setup) {
      const pending = await beginTotp();
      requireMfaSession(session);
      setSetup(pending);
    }
    setStage("setup");
  };

  const enableFactor = async () => {
    if (chooseTokens && !choice) return;
    await confirmTotp(code.trim(), (chooseTokens && choice) || undefined);
    requireMfaSession(session);
    refresh();
    notify("Authenticator Set Up");
    onEnrolled();
  };

  const handleSetupError = (error: unknown) => {
    if (!(error instanceof ApiError)) throw error;
    if (error.code === "STEP_UP_REQUIRED" && stage !== "stepUp") {
      setCode("");
      setStage("stepUp");
      return;
    }
    if (error.code === "REAUTH_REQUIRED") {
      setCode("");
      setStage("password");
      return;
    }
    if (error.code !== "ENTITY_NOT_FOUND") throw error;
    setSetup(undefined);
    setCode("");
    setStage("password");
    throw new Error("This setup expired. Confirm your password to start again.");
  };

  const save = stage === "setup" ? enableFactor : openSetup;

  const submit = (useKey: boolean) =>
    void run(async () => {
      requireMfaSession(session);
      if (stage === "password") {
        setPassword("");
        await confirmPassword(username, password);
      }
      if (stage === "stepUp") {
        setProof("");
        await (useKey ? securityKeyStepUp() : stepUp(proof));
      }
      try {
        requireMfaSession(session);
        await save();
      } catch (error) {
        handleSetupError(error);
      }
    });

  return (
    <Dialog
      key={stage}
      title="Set Up Authenticator"
      onClose={close}
      onSubmit={() => submit(false)}
      footer={
        <>
          <Button disabled={busy} onClick={close}>
            Cancel
          </Button>
          {stage === "stepUp" && canUseKey && (
            <Button disabled={busy} onClick={() => submit(true)}>
              Use Passkey Or Security Key
            </Button>
          )}
          {(stage !== "stepUp" || canUseCode) && (
            <Button
              type="submit"
              variant="primary"
              disabled={busy || (stage === "setup" && chooseTokens && !choice)}
            >
              {stage === "password"
                ? "Confirm Password"
                : stage === "stepUp"
                  ? "Confirm Code"
                  : "Enable Two-Factor Sign-In"}
            </Button>
          )}
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {stage === "password" ? (
          <>
            <p>Confirm your password in this session to set up an authenticator app.</p>
            <Field
              label="Current Password"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(event) => setPassword(event.currentTarget.value)}
            />
          </>
        ) : stage === "stepUp" ? (
          <>
            <p>Confirm two-factor sign-in to continue setting up your authenticator.</p>
            {canUseCode && <FactorCode value={proof} onChange={setProof} />}
            {!canUseCode && !canUseKey && (
              <p>Use a browser that supports WebAuthn to confirm with a registered credential.</p>
            )}
          </>
        ) : (
          setup && (
            <>
              <AuthenticatorSetup setup={setup} />
              <Field
                label="Authenticator Code"
                autoComplete="one-time-code"
                inputMode="numeric"
                pattern="[0-9]{6}"
                required
                value={code}
                onChange={(event) => setCode(event.currentTarget.value)}
              />
              <FactorImpact chooseTokens={chooseTokens} choice={choice} onChange={setChoice} />
            </>
          )
        )}
        <Problem text={problem} />
      </div>
    </Dialog>
  );
};

const ChangeDialog: FC<DialogProps & { action: Change; justEnrolled: boolean }> = ({
  action,
  justEnrolled,
  session,
  chooseTokens,
  canUseCode,
  canUseKey,
  onClose,
}) => {
  const { busy, problem, run } = useAsync();
  const refresh = useMfaRefresh();
  const [code, setCode] = useState("");
  const [choice, setChoice] = useState<AccessTokenChoice | "">("");
  const [stage, setStage] = useState<"change" | "stepUp" | "freshCode">("change");
  const [codes, setCodes] = useState<string[]>();
  const close = () => {
    if (!busy) onClose();
  };
  const needsChoice = action === "remove" && chooseTokens;
  const needsStepUp = stage === "stepUp";

  const blocked = !needsStepUp && needsChoice && !choice;
  const submitLabel = needsStepUp ? "Confirm Code" : ACTIONS[action];
  const submitVariant = needsStepUp || action === "generate" ? "primary" : "danger";
  const title = needsStepUp ? "Confirm Two-Factor Sign-In" : ACTIONS[action];
  const note = needsStepUp
    ? "Confirm two-factor sign-in to continue."
    : changeNote(action, justEnrolled);
  const showImpact = !needsStepUp && action === "remove";
  const showNewCode = stage === "freshCode" && canUseCode;

  const verifySession = async (useKey: boolean) => {
    await (useKey ? securityKeyStepUp() : stepUp(code));
    requireMfaSession(session);
    setCode("");
    setStage("freshCode");
    refresh();
  };

  const changeMfa = async (proof: MfaProof) => {
    const changed = await applyChange(action, proof, (needsChoice && choice) || undefined);
    requireMfaSession(session);
    refresh();
    if (changed) {
      setCodes(changed);
      setCode("");
      return;
    }
    notify(action === "remove" ? "Authenticator Removed" : "Recovery Codes Deleted");
    onClose();
  };

  const submit = (useKey: boolean) => {
    if (blocked) return;
    void run(async () => {
      requireMfaSession(session);
      setCode("");
      if (needsStepUp) return verifySession(useKey);
      try {
        const proof = useKey ? await securityKeyProof() : code;
        requireMfaSession(session);
        await changeMfa(proof);
      } catch (error) {
        if (!(error instanceof ApiError) || error.code !== "STEP_UP_REQUIRED") throw error;
        setStage("stepUp");
      }
    });
  };

  if (codes) return <RecoveryCodes codes={codes} onClose={onClose} />;

  return (
    <Dialog
      key={stage}
      title={title}
      onClose={close}
      onSubmit={() => submit(false)}
      footer={
        <FactorButtons
          busy={busy}
          blocked={blocked}
          showKey={canUseKey}
          showSubmit={canUseCode}
          submitLabel={submitLabel}
          variant={submitVariant}
          cancelLabel={justEnrolled ? "Set Up Later" : undefined}
          onKey={() => submit(true)}
          onClose={close}
        />
      }
    >
      <div className="flex flex-col gap-4">
        <p>{note}</p>
        {showImpact && (
          <FactorImpact chooseTokens={chooseTokens} choice={choice} onChange={setChoice} />
        )}
        {showNewCode && (
          <p>Wait for a new authenticator code, or enter a different unused recovery code.</p>
        )}
        {canUseCode && <FactorCode value={code} onChange={setCode} />}
        <Problem text={problem} />
      </div>
    </Dialog>
  );
};

function changeNote(action: Change, justEnrolled: boolean) {
  return justEnrolled
    ? "Save recovery codes in case you lose access to your authenticator. Wait for a new code in the app before continuing."
    : CHANGE_NOTES[action];
}

function applyChange(action: Change, proof: MfaProof, choice?: AccessTokenChoice) {
  switch (action) {
    case "remove":
      return removeTotp(proof, choice);
    case "clear":
      return clearRecoveryCodes(proof);
    case "generate":
      return generateRecoveryCodes(proof);
  }
}

const RecoveryCodes: FC<{ codes: string[]; onClose: () => void }> = ({ codes, onClose }) => (
  <Dialog
    title="Save Recovery Codes"
    onClose={onClose}
    footer={
      <>
        <Button onClick={onClose}>Done</Button>
        <Button
          variant="primary"
          onClick={() =>
            download(fileName("recovery-codes", "txt"), "text/plain", `${codes.join("\n")}\n`)
          }
        >
          Download Codes
        </Button>
      </>
    }
  >
    <p>
      Store these codes somewhere safe. Each code works once. This is the only time they are shown.
    </p>
    <ul className="mt-4 grid grid-cols-2 gap-2 font-mono text-sm">
      {codes.map((code) => (
        <li key={code} className="select-all">
          {code}
        </li>
      ))}
    </ul>
  </Dialog>
);
