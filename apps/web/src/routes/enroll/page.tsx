import { useQuery } from "@tanstack/react-query";
import { describe } from "@web/api/client";
import { enroll, fetchSetup } from "@web/auth/account";
import { Button, ButtonLink } from "@web/components/Button/Button";
import { Field } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { formValues } from "@web/components/Form/values";
import { AuthCard } from "@web/components/Shell/AuthCard";
import { AppLoading } from "@web/components/Suspense/AppLoading";
import { useAsync } from "@web/hooks/useAsync";
import { useSecretLink } from "@web/hooks/useSecretLink";
import path from "@web/routes/path";
import { type FC, useState } from "react";

/** Where an invitation, or a new password from an administrator, leads. */
const EnrollPage: FC = () => {
  const secret = useSecretLink();
  const { busy, problem, run } = useAsync();
  const [saved, setSaved] = useState<Awaited<ReturnType<typeof enroll>>>();
  const setup = useQuery({ queryKey: ["setup"], queryFn: fetchSetup });

  if (saved !== undefined) {
    return (
      <AuthCard title="Password Saved">
        <p className="mb-4">
          Username <strong>{saved.username}</strong>
        </p>
        {saved.signInEmail && (
          <p className="mb-4">
            {saved.signInEmail} can still sign in by email. Remove it in Account Settings if you
            don’t recognize it.
          </p>
        )}
        {saved.passkeysEnded > 0 && (
          <p className="mb-4">Register new sign-in passkeys after you sign in.</p>
        )}
        {saved.contentNeedsKey && (
          <p className="mb-4">
            Your encrypted data still needs an existing device or recovery key.
          </p>
        )}
        <ButtonLink to={path.signIn} variant="primary" className="w-full">
          Sign In
        </ButtonLink>
      </AuthCard>
    );
  }
  if (setup.isPending) return <AppLoading />;
  if (setup.isError) {
    return (
      <AuthCard title="Choose A Password">
        <Problem text={describe(setup.error)} />
        <Button className="mt-4" onClick={() => void setup.refetch()}>
          Try Again
        </Button>
      </AuthCard>
    );
  }
  const { passwordMinLength } = setup.data;
  return (
    <AuthCard title="Choose A Password">
      <form
        className="flex flex-col gap-4"
        onSubmit={(event) => {
          const value = formValues(event);
          void run(async () => {
            const result = await enroll(secret, value("password"), passwordMinLength);
            // The link is used up: its secret leaves the address and the history.
            window.history.replaceState(window.history.state, "", window.location.pathname);
            setSaved(result);
          });
        }}
      >
        <Field
          label={`Password (${passwordMinLength} Characters Or More)`}
          name="password"
          type="password"
          autoComplete="new-password"
          minLength={passwordMinLength}
          required
        />
        <Button type="submit" variant="primary" disabled={busy}>
          Save Password
        </Button>
        <Problem text={problem} />
      </form>
    </AuthCard>
  );
};

export default EnrollPage;
