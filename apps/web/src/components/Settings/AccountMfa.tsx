import type { AccessTokenChoice, TotpSetupResponse } from "@rsauth/contracts";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, describe } from "@web/api/client";
import { confirmPassword, fetchSetup } from "@web/auth/account";
import {
  beginTotp,
  clearRecoveryCodes,
  confirmTotp,
  generateRecoveryCodes,
  removeTotp,
  stepUp,
} from "@web/auth/mfa";
import { useToken, useUser } from "@web/auth/session";
import { getToken } from "@web/auth/token";
import { Button } from "@web/components/Button/Button";
import { Card, Fact } from "@web/components/Card/Card";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Field } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { AuthenticatorSetup, FactorImpact } from "@web/components/Settings/MfaFields";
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
type DialogProps = {
  session: string;
  chooseTokens: boolean;
  onClose: () => void;
};

export const AccountMfa: FC = () => {
  const { mfa } = useUser();
  const session = useToken();

  if (!mfa || !session) return null;
  return <MfaCard key={session} session={session} />;
};

const MfaCard: FC<{ session: string }> = ({ session }) => {
  const { mfa, username } = useUser();
  const settings = useQuery({ queryKey: ["setup"], queryFn: fetchSetup });
  const [action, setAction] = useState<Change | "enroll" | "firstCodes" | "stepUp">();
  if (!mfa) return null;

  const authenticator = mfa.factors.includes("totp");
  const chooseTokens = settings.data?.accessTokenChoice;
  const close = () => setAction(undefined);
  const canRemove = !mfa.required;
  const canProve = authenticator || mfa.recoveryCodes > 0;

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
          {!authenticator && (
            <Button small disabled={chooseTokens === undefined} onClick={() => setAction("enroll")}>
              Set Up Authenticator
            </Button>
          )}
          {canProve && (
            <Button small onClick={() => setAction("generate")}>
              {ACTIONS.generate}
            </Button>
          )}
          {canProve && (
            <Button small onClick={() => setAction("stepUp")}>
              Confirm Two-Factor Sign-In
            </Button>
          )}
          {mfa.recoveryCodes > 0 && (
            <Button small onClick={() => setAction("clear")}>
              {ACTIONS.clear}
            </Button>
          )}
          {authenticator && canRemove && (
            <Button small disabled={chooseTokens === undefined} onClick={() => setAction("remove")}>
              {ACTIONS.remove}
            </Button>
          )}
        </div>
      </Card>
      {action === "enroll" && chooseTokens !== undefined && (
        <EnrollDialog
          username={username}
          session={session}
          chooseTokens={chooseTokens}
          onClose={close}
          onEnrolled={() => setAction("firstCodes")}
        />
      )}
      {action === "stepUp" && <StepUpDialog session={session} onClose={close} />}
      {action && action !== "enroll" && action !== "stepUp" && (
        <ChangeDialog
          action={action === "firstCodes" ? "generate" : action}
          justEnrolled={action === "firstCodes"}
          session={session}
          chooseTokens={chooseTokens ?? false}
          onClose={close}
        />
      )}
    </>
  );
};

function requireSession(session: string): void {
  if (getToken() !== session) throw new Error("Your sign-in changed. Open Account Settings again.");
}

const StepUpDialog: FC<{ session: string; onClose: () => void }> = ({ session, onClose }) => {
  const [code, setCode] = useState("");
  const { busy, problem, run } = useAsync();
  const refresh = useMfaRefresh();
  const confirm = () =>
    void run(async () => {
      requireSession(session);
      setCode("");
      await stepUp(code);
      requireSession(session);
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
      onSubmit={confirm}
      footer={
        <Button type="submit" variant="primary" disabled={busy}>
          Confirm Code
        </Button>
      }
    >
      <div className="flex flex-col gap-4">
        <p>Use a fresh code before retrying a sensitive account action.</p>
        <Field
          label="Authenticator Or Recovery Code"
          value={code}
          required
          autoComplete="one-time-code"
          onChange={(event) => setCode(event.currentTarget.value)}
        />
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
  onClose,
  onEnrolled,
}) => {
  const { busy, problem, run } = useAsync();
  const refresh = useMfaRefresh();
  const [password, setPassword] = useState("");
  const [setup, setSetup] = useState<TotpSetupResponse>();
  const [needsPassword, setNeedsPassword] = useState(true);
  const [code, setCode] = useState("");
  const [choice, setChoice] = useState<AccessTokenChoice | "">("");
  const close = () => {
    if (!busy) onClose();
  };

  const verifyPassword = async () => {
    setPassword("");
    await confirmPassword(username, password);
    requireSession(session);
    if (!setup) {
      const pending = await beginTotp();
      requireSession(session);
      setSetup(pending);
    }
    setNeedsPassword(false);
  };

  const resumeSetup = (error: unknown) => {
    if (!(error instanceof ApiError)) throw error;
    if (error.code === "REAUTH_REQUIRED" || error.code === "ENTITY_NOT_FOUND") {
      setCode("");
      setNeedsPassword(true);
    }
    if (error.code === "REAUTH_REQUIRED") return;
    if (error.code !== "ENTITY_NOT_FOUND") throw error;
    setSetup(undefined);
    throw new Error("This setup expired. Confirm your password to start again.");
  };

  const enableFactor = async () => {
    if (chooseTokens && !choice) return;
    try {
      await confirmTotp(code.trim(), (chooseTokens && choice) || undefined);
    } catch (error) {
      return resumeSetup(error);
    }
    requireSession(session);
    refresh();
    notify("Authenticator Set Up");
    onEnrolled();
  };

  const submit = () =>
    void run(async () => {
      requireSession(session);
      await (needsPassword ? verifyPassword() : enableFactor());
    });

  return (
    <Dialog
      key={needsPassword ? "password" : "setup"}
      title="Set Up Authenticator"
      onClose={close}
      onSubmit={submit}
      footer={
        <>
          <Button disabled={busy} onClick={close}>
            Cancel
          </Button>
          <Button
            type="submit"
            variant="primary"
            disabled={busy || (!needsPassword && chooseTokens && !choice)}
          >
            {needsPassword ? "Confirm Password" : "Enable Two-Factor Sign-In"}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {needsPassword ? (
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

  const verifySession = async (proof: string) => {
    await stepUp(proof);
    requireSession(session);
    setCode("");
    setStage("freshCode");
    refresh();
  };

  const changeMfa = async (proof: string) => {
    const changed = await applyChange(action, proof, (needsChoice && choice) || undefined);
    requireSession(session);
    refresh();
    if (changed) {
      setCodes(changed);
      setCode("");
      return;
    }
    notify(action === "remove" ? "Authenticator Removed" : "Recovery Codes Deleted");
    onClose();
  };

  const submit = () =>
    void run(async () => {
      requireSession(session);
      const proof = code.trim();
      if (needsStepUp) return verifySession(proof);
      if (needsChoice && !choice) return;

      try {
        await changeMfa(proof);
      } catch (error) {
        if (!(error instanceof ApiError) || error.code !== "STEP_UP_REQUIRED") throw error;
        setCode("");
        setStage("stepUp");
      }
    });

  if (codes) return <RecoveryCodes codes={codes} onClose={onClose} />;

  return (
    <Dialog
      key={stage}
      title={needsStepUp ? "Confirm Two-Factor Sign-In" : ACTIONS[action]}
      onClose={close}
      onSubmit={submit}
      footer={
        <>
          <Button disabled={busy} onClick={close}>
            {justEnrolled ? "Set Up Later" : "Cancel"}
          </Button>
          <Button
            type="submit"
            variant={needsStepUp || action === "generate" ? "primary" : "danger"}
            disabled={busy || (!needsStepUp && needsChoice && !choice)}
          >
            {needsStepUp ? "Confirm Code" : ACTIONS[action]}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {needsStepUp ? (
          <p>Confirm this session with an authenticator code or an unused recovery code.</p>
        ) : (
          <>
            <p>
              {justEnrolled
                ? "Save recovery codes in case you lose access to your authenticator. Wait for a new code in the app before continuing."
                : CHANGE_NOTES[action]}
            </p>
            {action === "remove" && (
              <FactorImpact chooseTokens={chooseTokens} choice={choice} onChange={setChoice} />
            )}
            {stage === "freshCode" && (
              <p>Wait for a new authenticator code, or enter a different unused recovery code.</p>
            )}
          </>
        )}
        <Field
          label="Authenticator Or Recovery Code"
          autoComplete="one-time-code"
          autoCapitalize="none"
          spellCheck={false}
          required
          value={code}
          onChange={(event) => setCode(event.currentTarget.value)}
        />
        <Problem text={problem} />
      </div>
    </Dialog>
  );
};

function applyChange(action: Change, proof: string, choice?: AccessTokenChoice) {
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
