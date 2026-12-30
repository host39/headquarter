import { useQuery } from "@tanstack/react-query";
import { describe } from "@web/api/client";
import { fetchSetup, register, signIn, verifyCode } from "@web/auth/account";
import { useToken } from "@web/auth/session";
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
  onChallenge: (challenge: string) => void;
  administratorPasswordEnrollment: boolean;
}> = ({ onChallenge, administratorPasswordEnrollment }) => {
  const { busy, problem, run } = useAsync();
  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    const value = formValues(event);
    void run(async () => {
      const step = await signIn(value("username"), value("password"));
      if (step) onChallenge(step.challenge);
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

export const CodeForm: FC<{ challenge: string }> = ({ challenge }) => {
  const { busy, problem, run } = useAsync();
  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    const value = formValues(event);
    void run(() => verifyCode(challenge, value("code")));
  };
  return (
    <form className="flex flex-col gap-4" onSubmit={onSubmit}>
      <Field
        label="Authenticator Or Recovery Code"
        name="code"
        autoComplete="one-time-code"
        required
      />
      <Submit busy={busy}>Continue</Submit>
      <Problem text={problem} />
    </form>
  );
};

/** `first` creates the administrator, who needs the token from the server's log. */
const RegisterForm: FC<{ first: boolean; passwordMinLength: number }> = ({
  first,
  passwordMinLength,
}) => {
  const { busy, problem, run } = useAsync();
  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    const value = formValues(event);
    void run(() =>
      register({
        username: value("username"),
        displayName: value("displayName"),
        password: value("password"),
        passwordMinLength,
        setupToken: first ? value("setupToken") : undefined,
      })
    );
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
  const [challenge, setChallenge] = useState<string>();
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
  if (setup.data.needsSetup) {
    return (
      <AuthCard title="Create The Administrator">
        <RegisterForm first passwordMinLength={setup.data.passwordMinLength} />
      </AuthCard>
    );
  }
  if (challenge) {
    return (
      <AuthCard title="Second Step">
        <CodeForm challenge={challenge} />
      </AuthCard>
    );
  }
  return (
    <AuthCard title={joining ? "Create Account" : "Sign In"}>
      {joining ? (
        <RegisterForm first={false} passwordMinLength={setup.data.passwordMinLength} />
      ) : (
        <SignInForm
          onChallenge={setChallenge}
          administratorPasswordEnrollment={setup.data.administratorPasswordEnrollment}
        />
      )}
      {!joining && (
        <div className="mt-4 flex flex-wrap gap-2">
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

export default SignInPage;
