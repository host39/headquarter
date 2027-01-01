import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError } from "@web/api/client";
import { confirmPassword, fetchSetup, signOut } from "@web/auth/account";
import { changeEmail, confirmEmail, removeEmail } from "@web/auth/email";
import { stepUp } from "@web/auth/mfa";
import { useToken, useUser } from "@web/auth/session";
import { getToken } from "@web/auth/token";
import { securityKeyStepUp, supportsPasskeys } from "@web/auth/webauthn";
import { Button } from "@web/components/Button/Button";
import { Card, Fact } from "@web/components/Card/Card";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Field } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { notify } from "@web/components/Shell/Notices";
import { useAsync } from "@web/hooks/useAsync";
import { type FC, useState } from "react";

type Action = "change" | "remove";

export const VerifiedEmail: FC = () => {
  const setup = useQuery({ queryKey: ["setup"], queryFn: fetchSetup });
  const { email } = useUser();
  const session = useToken();
  const [action, setAction] = useState<Action>();
  if (!session || !setup.data?.methods.includes("email")) return null;

  return (
    <>
      <Card
        title="Verified Email"
        className="max-w-2xl"
        padded
        actions={
          <>
            <Button small onClick={() => setAction("change")}>
              {email ? "Change Email" : "Add Email"}
            </Button>
            {email && (
              <Button small onClick={() => setAction("remove")}>
                Remove Email
              </Button>
            )}
          </>
        }
      >
        <Fact name="Email Address">{email || "None"}</Fact>
        <p className="mt-3 text-sm text-muted">
          Use a verified address to sign in by email
          {setup.data.passwordRecovery ? " or recover your password" : ""}.
        </p>
      </Card>
      {action && (
        <EmailDialog
          key={session}
          action={action}
          session={session}
          passwordEnabled={setup.data.methods.includes("password")}
          title={
            action === "remove"
              ? "Remove Verified Email"
              : email
                ? "Change Verified Email"
                : "Add Verified Email"
          }
          onClose={() => setAction(undefined)}
        />
      )}
    </>
  );
};

const EmailDialog: FC<{
  action: Action;
  session: string;
  passwordEnabled: boolean;
  title: string;
  onClose: () => void;
}> = ({ action, session, passwordEnabled, title, onClose }) => {
  const user = useUser();
  const client = useQueryClient();
  const { busy, problem, run } = useAsync();
  const [email, setEmail] = useState("");
  const [sent, setSent] = useState(false);
  const [code, setCode] = useState("");
  const [reauth, setReauth] = useState(false);
  const [needsFactor, setNeedsFactor] = useState(false);
  const [factor, setFactor] = useState("");
  const [signInAgain, setSignInAgain] = useState(false);
  const [password, setPassword] = useState("");
  const removing = action === "remove";
  const close = () => {
    if (!busy) onClose();
  };

  const handleReauth = (error: unknown) => {
    if (!(error instanceof ApiError)) throw error;
    if (error.code === "REAUTH_REQUIRED" && passwordEnabled) {
      setReauth(true);
    } else if (error.code === "STEP_UP_REQUIRED") {
      setNeedsFactor(true);
    } else if (error.code === "REAUTH_REQUIRED") {
      setSignInAgain(true);
    } else {
      throw error;
    }
  };

  const requireCurrentSession = () => {
    if (getToken() !== session)
      throw new Error("Your sign-in changed. Open Account Settings again.");
  };

  const apply = async (sendAgain: boolean, useKey: boolean) => {
    requireCurrentSession();
    if (needsFactor) {
      setFactor("");
      await (useKey ? securityKeyStepUp() : stepUp(factor));
      setNeedsFactor(false);
      requireCurrentSession();
    }
    if (reauth) {
      setPassword("");
      await confirmPassword(user.username, password);
      setReauth(false);
    }
    requireCurrentSession();
    if (!removing && (!sent || sendAgain)) {
      await changeEmail(email.trim());
      setSent(true);
      return;
    }
    await (removing ? removeEmail() : confirmEmail(code, session));
    requireCurrentSession();
    void client.invalidateQueries({
      predicate: (query) =>
        ["me", "people", "sessions", "tokens"].includes(String(query.queryKey[0])),
    });
    notify(removing ? "Verified Email Removed" : "Email Verified");
    onClose();
  };

  const submit = (sendAgain = false, useKey = false) =>
    void run(() => apply(sendAgain, useKey).catch(handleReauth));

  return (
    <Dialog
      title={title}
      onClose={close}
      onSubmit={signInAgain ? undefined : () => submit((reauth || needsFactor) && sent)}
      footer={
        <>
          <Button disabled={busy} onClick={close}>
            Cancel
          </Button>
          {signInAgain ? (
            <Button disabled={busy} variant="primary" onClick={() => void run(signOut)}>
              Sign Out
            </Button>
          ) : (
            <Button type="submit" variant={removing ? "danger" : "primary"} disabled={busy}>
              {emailSubmitLabel(removing, sent, reauth || needsFactor)}
            </Button>
          )}
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {signInAgain ? (
          <p>Sign in again to make this change.</p>
        ) : (
          <>
            {removing ? (
              <p>
                Remove {user.email}? This signs you out on other devices and revokes your access
                tokens.
              </p>
            ) : (
              <ChangeEmailFields
                sent={sent}
                email={email}
                onEmail={setEmail}
                replacing={Boolean(user.email)}
                confirming={!reauth && !needsFactor}
                code={code}
                onCode={setCode}
                onResend={() => submit(true)}
                busy={busy}
              />
            )}
            {needsFactor && (
              <EmailSecondFactor
                value={factor}
                onChange={setFactor}
                onUseKey={() => submit(sent, true)}
                busy={busy}
              />
            )}
            {reauth && (
              <>
                <Field
                  label="Current Password"
                  type="password"
                  value={password}
                  autoComplete="current-password"
                  required
                  onChange={(event) => setPassword(event.currentTarget.value)}
                />
                <Button onClick={() => setSignInAgain(true)}>Sign In Again Instead</Button>
              </>
            )}
          </>
        )}
        <Problem text={problem} />
      </div>
    </Dialog>
  );
};

const EmailSecondFactor: FC<{
  value: string;
  onChange: (value: string) => void;
  busy: boolean;
  onUseKey: () => void;
}> = ({ value, onChange, busy, onUseKey }) => {
  const { mfa } = useUser();
  return (
    <>
      <Field
        label="Authenticator Or Recovery Code"
        value={value}
        autoComplete="one-time-code"
        required
        onChange={(event) => onChange(event.currentTarget.value)}
      />
      {mfa?.factors.includes("webauthn") && supportsPasskeys() && (
        <Button disabled={busy} onClick={onUseKey}>
          Verify With A Security Key
        </Button>
      )}
    </>
  );
};

function emailSubmitLabel(removing: boolean, sent: boolean, provingIdentity: boolean) {
  if (removing) return "Remove Email";
  return sent && !provingIdentity ? "Verify Email" : "Send Code";
}

const ChangeEmailFields: FC<{
  sent: boolean;
  email: string;
  onEmail: (email: string) => void;
  replacing: boolean;
  confirming: boolean;
  code: string;
  onCode: (code: string) => void;
  onResend: () => void;
  busy: boolean;
}> = ({ sent, email, onEmail, replacing, confirming, code, onCode, onResend, busy }) => {
  if (sent) {
    return (
      <>
        <p>Enter the code sent to {email}.</p>
        {confirming && (
          <>
            <Field
              label="Email Code"
              value={code}
              autoComplete="one-time-code"
              required
              onChange={(event) => onCode(event.currentTarget.value)}
            />
            <Button disabled={busy} onClick={onResend}>
              Resend Code
            </Button>
          </>
        )}
      </>
    );
  }
  return (
    <>
      <Field
        label="Email Address"
        value={email}
        type="email"
        autoComplete="email"
        required
        onChange={(event) => onEmail(event.currentTarget.value)}
      />
      {replacing && (
        <p>Changing your email signs you out on other devices and revokes your access tokens.</p>
      )}
    </>
  );
};
