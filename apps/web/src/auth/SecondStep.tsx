import { accessTokenChoiceSchema, type TotpSetupResponse } from "@rsauth/contracts";
import { beginSignInTotp, type Challenge, confirmSignInTotp, verifyCode } from "@web/auth/account";
import { supportsPasskeys, verifySecurityKey } from "@web/auth/webauthn";
import { Button } from "@web/components/Button/Button";
import { Field } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { formValues } from "@web/components/Form/values";
import { AuthenticatorSetup } from "@web/components/Settings/MfaFields";
import { AuthCard } from "@web/components/Shell/AuthCard";
import { notify } from "@web/components/Shell/Notices";
import { useAsync } from "@web/hooks/useAsync";
import { type FC, type FormEvent, useState } from "react";

export const SecondStep: FC<{ step: Challenge; accessTokenChoice: boolean; back: () => void }> = ({
  step,
  accessTokenChoice,
  back,
}) => {
  const [authenticator, setAuthenticator] = useState<TotpSetupResponse>();
  const { busy, problem, run } = useAsync();
  const enrolling = step.status === "mfa_enrollment_required";
  const canUseCode = step.factors.includes("totp") || step.factors.includes("recovery_code");
  const canUseKey = !enrolling && step.factors.includes("webauthn") && supportsPasskeys();

  const submit = (event: FormEvent<HTMLFormElement>) => {
    const value = formValues(event);
    void run(async () => {
      if (!enrolling) return verifyCode(step, value("code"));
      const tokens = accessTokenChoice
        ? accessTokenChoiceSchema.parse(value("accessTokens"))
        : undefined;
      await confirmSignInTotp(step, value("code"), tokens);
      notify(
        "Two-factor sign-in is enabled. Save recovery codes in Account Settings with a fresh authenticator code."
      );
    });
  };

  return (
    <AuthCard title={enrolling ? "Set Up An Authenticator" : "Second Step"}>
      {enrolling && !authenticator && (
        <div className="flex flex-col gap-4">
          <p>Your account requires an authenticator app to sign in.</p>
          <Button
            variant="primary"
            disabled={busy}
            onClick={() =>
              void run(async () => setAuthenticator(await beginSignInTotp(step.challenge)))
            }
          >
            Start Setup
          </Button>
        </div>
      )}
      {(enrolling ? Boolean(authenticator) : canUseCode) && (
        <form className="flex flex-col gap-4" onSubmit={submit}>
          {authenticator && <AuthenticatorSetup setup={authenticator} />}
          {authenticator && <EnrollmentImpact accessTokenChoice={accessTokenChoice} />}
          <Field
            label={
              step.factors.includes("recovery_code")
                ? "Authenticator Or Recovery Code"
                : "Authenticator Code"
            }
            name="code"
            autoComplete="one-time-code"
            required
          />
          <Button type="submit" variant="primary" disabled={busy}>
            {enrolling ? "Confirm Authenticator" : "Continue"}
          </Button>
        </form>
      )}
      {canUseKey && (
        <Button
          className="mt-3"
          disabled={busy}
          onClick={() => void run(() => verifySecurityKey(step))}
        >
          Use A Security Key
        </Button>
      )}
      {!enrolling && !canUseCode && !canUseKey && (
        <Problem text="Use another configured sign-in method or contact your administrator." />
      )}
      <Problem text={problem} />
      <Button className="mt-4" onClick={back} disabled={busy}>
        Back To Sign In
      </Button>
    </AuthCard>
  );
};

const EnrollmentImpact: FC<{ accessTokenChoice: boolean }> = ({ accessTokenChoice }) => (
  <>
    <p>Adding an authenticator ends existing sessions.</p>
    {accessTokenChoice ? (
      <label className="flex flex-col gap-2">
        Existing Access Tokens
        <select className="field" name="accessTokens" defaultValue="" required>
          <option value="" disabled>
            Choose What Happens
          </option>
          <option value="end">End Access Tokens</option>
          <option value="keep">Keep Access Tokens</option>
        </select>
      </label>
    ) : (
      <p>Existing access tokens will also end.</p>
    )}
  </>
);
