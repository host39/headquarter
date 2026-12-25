import { enroll } from "@web/auth/account";
import { Button, ButtonLink } from "@web/components/Button/Button";
import { Field } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { formValues } from "@web/components/Form/values";
import { AuthCard } from "@web/components/Shell/AuthCard";
import { useAsync } from "@web/hooks/useAsync";
import { useSecretLink } from "@web/hooks/useSecretLink";
import path from "@web/routes/path";
import { type FC, useState } from "react";

/** Where an invitation, or a new password from an administrator, leads. */
const EnrollPage: FC = () => {
  const secret = useSecretLink();
  const { busy, problem, run } = useAsync();
  const [username, setUsername] = useState<string>();

  if (username !== undefined) {
    return (
      <AuthCard title="Password Saved">
        <p className="mb-4">
          Username <strong>{username}</strong>
        </p>
        <ButtonLink to={path.signIn} variant="primary" className="w-full">
          Sign In
        </ButtonLink>
      </AuthCard>
    );
  }
  return (
    <AuthCard title="Choose A Password">
      <form
        className="flex flex-col gap-4"
        onSubmit={(event) => {
          const value = formValues(event);
          void run(async () => {
            const name = await enroll(secret, value("password"));
            // The link is used up: its secret leaves the address and the history.
            window.history.replaceState(window.history.state, "", window.location.pathname);
            setUsername(name);
          });
        }}
      >
        <Field
          label="Password (12 Characters Or More)"
          name="password"
          type="password"
          autoComplete="new-password"
          minLength={12}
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
