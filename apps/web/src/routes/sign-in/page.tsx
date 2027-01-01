import { useQuery } from "@tanstack/react-query";
import { describe } from "@web/api/client";
import { type Challenge, fetchSetup, register, signIn } from "@web/auth/account";
import { SecondStep } from "@web/auth/SecondStep";
import { useToken } from "@web/auth/session";
import { signInPasskey, supportsPasskeys } from "@web/auth/webauthn";
import { Button, ButtonLink } from "@web/components/Button/Button";
import { Field } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { formValues } from "@web/components/Form/values";
import { AuthCard } from "@web/components/Shell/AuthCard";
import { AppLoading } from "@web/components/Suspense/AppLoading";
import { useAsync } from "@web/hooks/useAsync";
import path from "@web/routes/path";
import { type FC, type FormEvent, useState } from "react";
import { Navigate, useLocation } from "react-router-dom";

const Submit: FC<{ busy: boolean; children: string }> = ({ busy, children }) => (
  <Button type="submit" variant="primary" className="w-full" disabled={busy}>
    {children}
  </Button>
);

const Username: FC = () => (
  <Field label="Username" name="username" autoComplete="username" autoCapitalize="none" required />
);

const SignInForm: FC<{
  onChallenge: (challenge: Challenge) => void;
  administratorPasswordEnrollment: boolean;
}> = ({ onChallenge, administratorPasswordEnrollment }) => {
  const { busy, problem, run } = useAsync();
  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    const value = formValues(event);
    void run(async () => {
      const step = await signIn(value("username"), value("password"));
      if (step) onChallenge(step);
    });
  };
  return (
    <form className="flex flex-col gap-4" onSubmit={onSubmit}>
      <Username />
      <Field
        label="Password"
        name="password"
        type="password"
        autoComplete="current-password"
        required
      />
      <Submit busy={busy}>Sign In</Submit>
      <Problem text={problem} />
      <p className="text-sm text-muted">
        Trouble signing in on a new device? Try a device you have signed in on before.
        {administratorPasswordEnrollment && " You can also ask an administrator for help."}
      </p>
    </form>
  );
};

/** `first` creates the administrator, who needs the token from the server's log. */
const RegisterForm: FC<{
  first: boolean;
  passwordMinLength: number;
  onChallenge: (challenge: Challenge) => void;
  onCreated: () => void;
}> = ({ first, passwordMinLength, onChallenge, onCreated }) => {
  const { busy, problem, run } = useAsync();
  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    const value = formValues(event);
    void run(async () => {
      try {
        const challenge = await register({
          username: value("username"),
          displayName: value("displayName"),
          password: value("password"),
          passwordMinLength,
          setupToken: first ? value("setupToken") : undefined,
        });
        if (challenge) onChallenge(challenge);
      } finally {
        onCreated();
      }
    });
  };
  return (
    <form className="flex flex-col gap-4" onSubmit={onSubmit}>
      <Field label="Name" name="displayName" autoComplete="name" required />
      <Username />
      <Field
        label={`Password (${passwordMinLength} Characters Or More)`}
        name="password"
        type="password"
        autoComplete="new-password"
        minLength={passwordMinLength}
        required
      />
      {first && <Field label="Setup Token" name="setupToken" autoComplete="off" required />}
      <Submit busy={busy}>Create Account</Submit>
      <Problem text={problem} />
    </form>
  );
};

const SignInPage: FC = () => {
  const token = useToken();
  const { state } = useLocation();
  const setup = useQuery({ queryKey: ["setup"], queryFn: fetchSetup });
  const [challenge, setChallenge] = useState<Challenge>();
  const [joining, setJoining] = useState(false);

  if (token) return <Navigate to={state?.from ?? path.home} replace />;
  if (setup.isPending) return <AppLoading />;
  if (setup.isError) {
    return (
      <AuthCard title="Sign In">
        <Problem text={describe(setup.error)} />
        <Button className="mt-4" onClick={() => void setup.refetch()}>
          Try Again
        </Button>
      </AuthCard>
    );
  }
  const onCreated = () => {
    void setup.refetch();
  };
  if (challenge) {
    return (
      <SecondStep
        step={challenge}
        accessTokenChoice={setup.data.accessTokenChoice}
        back={() => {
          setChallenge(undefined);
          setJoining(false);
        }}
      />
    );
  }
  if (setup.data.needsSetup) {
    return (
      <AuthCard title="Create The Administrator">
        <RegisterForm
          first
          passwordMinLength={setup.data.passwordMinLength}
          onChallenge={setChallenge}
          onCreated={onCreated}
        />
      </AuthCard>
    );
  }
  return (
    <AuthCard title={joining ? "Create Account" : "Sign In"}>
      {joining ? (
        <RegisterForm
          first={false}
          passwordMinLength={setup.data.passwordMinLength}
          onChallenge={setChallenge}
          onCreated={onCreated}
        />
      ) : (
        <SignInForm
          onChallenge={setChallenge}
          administratorPasswordEnrollment={setup.data.administratorPasswordEnrollment}
        />
      )}
      {!joining && (
        <div className="mt-4 flex flex-wrap gap-2">
          {setup.data.methods.includes("passkey") && supportsPasskeys() && <PasskeySignIn />}
          {setup.data.passwordRecovery && (
            <ButtonLink to={path.recoverPassword}>Forgot Password?</ButtonLink>
          )}
          {setup.data.methods.includes("email") && (
            <ButtonLink to={path.emailSignIn}>Sign In With Email</ButtonLink>
          )}
        </div>
      )}
      {setup.data.registration !== "off" && (
        <button
          type="button"
          className="text-link mt-4 min-h-10"
          onClick={() => setJoining(!joining)}
        >
          {joining ? "Sign In" : "Create Account"}
        </button>
      )}
    </AuthCard>
  );
};

const PasskeySignIn: FC = () => {
  const { busy, problem, run } = useAsync();
  return (
    <div className="flex w-full flex-col items-start gap-2">
      <Button disabled={busy} onClick={() => void run(signInPasskey)}>
        Sign In With A Passkey
      </Button>
      <Problem text={problem} />
      {problem && (
        <p className="text-sm text-muted">
          If you lost your passkey, sign in with your password or another configured method.
        </p>
      )}
    </div>
  );
};

export default SignInPage;
