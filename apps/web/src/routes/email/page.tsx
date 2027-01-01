import { describe } from "@web/api/client";
import { type Challenge, enroll, fetchSetup, signOut } from "@web/auth/account";
import { beginEmail, type MailProof, redeemRecovery, signInByEmail } from "@web/auth/email";
import { keepMailLinkForSignOut, type MailLinkKind, takeMailLink } from "@web/auth/mail-link";
import { SecondStep } from "@web/auth/SecondStep";
import { useToken } from "@web/auth/session";
import { Button, ButtonLink } from "@web/components/Button/Button";
import { Field } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { formValues } from "@web/components/Form/values";
import { AuthCard } from "@web/components/Shell/AuthCard";
import { AppLoading } from "@web/components/Suspense/AppLoading";
import { useAsync } from "@web/hooks/useAsync";
import { useFetch } from "@web/hooks/useFetch";
import path from "@web/routes/path";
import { type FC, lazy, Suspense, useEffect, useRef, useState } from "react";
import { Navigate } from "react-router-dom";

const Captcha = lazy(async () => ({
  default: (await import("@web/routes/email/captcha")).Captcha,
}));

type MailRequest = { request: string; expiresAt: number };
type Recovery = Awaited<ReturnType<typeof redeemRecovery>>;
type Saved = Awaited<ReturnType<typeof enroll>>;

const RecoveryPassword: FC<{ recovery: Recovery; minimum: number }> = ({ recovery, minimum }) => {
  const { busy, problem, run } = useAsync();
  const [saved, setSaved] = useState<Saved>();
  const ended = recovery.passkeysEnded + (saved?.passkeysEnded ?? 0);
  const signInEmail = saved?.signInEmail ?? recovery.signInEmail;
  return (
    <AuthCard title={saved ? "Password Saved" : "Choose A Password"}>
      {ended > 0 && <p className="mb-4">Register new sign-in passkeys after you sign in.</p>}
      {(recovery.contentNeedsKey || saved?.contentNeedsKey) && (
        <p className="mb-4">Your encrypted data still needs an existing device or recovery key.</p>
      )}
      {signInEmail && (
        <p className="mb-4">
          {signInEmail} can still sign in by email. Remove it in Account Settings if you don’t
          recognize it.
        </p>
      )}
      {saved ? (
        <ButtonLink to={path.signIn} variant="primary" className="w-full">
          Sign In
        </ButtonLink>
      ) : (
        <form
          className="flex flex-col gap-4"
          onSubmit={(event) => {
            const value = formValues(event);
            void run(async () =>
              setSaved(await enroll(recovery.enrollment, value("password"), minimum))
            );
          }}
        >
          <Field
            label={`Password (${minimum} Characters Or More)`}
            name="password"
            type="password"
            autoComplete="new-password"
            minLength={minimum}
            required
          />
          <Button type="submit" variant="primary" disabled={busy}>
            Save Password
          </Button>
          <Problem text={problem} />
          <ButtonLink to={path.signIn}>Back To Sign In</ButtonLink>
        </form>
      )}
    </AuthCard>
  );
};

const MailCodeForms: FC<{
  kind: MailLinkKind;
  verify: (proof: MailProof) => void;
  captchaRequired: boolean;
  busy: boolean;
  run: ReturnType<typeof useAsync>["run"];
}> = ({ kind, verify, captchaRequired, busy, run }) => {
  const [email, setEmail] = useState<string>();
  const [requests, setRequests] = useState<MailRequest[]>([]);
  const [resending, setResending] = useState(false);
  const [captcha, setCaptcha] = useState<string>();
  const [captchaAttempt, setCaptchaAttempt] = useState(0);

  const sendMail = async (address: string) => {
    try {
      const { request, expiresInSecs } = await beginEmail(kind, address, captcha);
      const now = Date.now();
      setRequests((previous) => [
        { request, expiresAt: now + expiresInSecs * 1000 },
        ...previous.filter((entry) => entry.expiresAt > now),
      ]);
      setEmail(address);
      setResending(false);
    } finally {
      setCaptcha(undefined);
      setCaptchaAttempt((attempt) => attempt + 1);
    }
  };

  return email && !resending ? (
    <form
      className="flex flex-col gap-4"
      onSubmit={(event) => {
        const value = formValues(event);
        const valid = requests.filter((entry) => entry.expiresAt > Date.now());
        verify({ email, code: value("code"), requests: valid.map((entry) => entry.request) });
      }}
    >
      <p>If this address is eligible, you’ll receive an email with a code and a link.</p>
      <Field label="Email Code" name="code" autoComplete="one-time-code" required />
      <Button type="submit" variant="primary" disabled={busy}>
        Continue
      </Button>
      <Button disabled={busy} onClick={() => setResending(true)}>
        Resend Email
      </Button>
      <Button
        disabled={busy}
        onClick={() => {
          setEmail(undefined);
          setRequests([]);
        }}
      >
        Use A Different Address
      </Button>
    </form>
  ) : (
    <form
      className="flex flex-col gap-4"
      onSubmit={(event) => {
        const value = formValues(event);
        if (captchaRequired && !captcha) return;
        const address = email ?? value("email").trim();
        void run(() => sendMail(address));
      }}
    >
      {email ? (
        <p>Send another email to {email}.</p>
      ) : (
        <Field label="Email Address" name="email" type="email" autoComplete="email" required />
      )}
      {captchaRequired && (
        <Suspense fallback={<p>Loading verification…</p>}>
          <Captcha key={captchaAttempt} onAnswer={setCaptcha} />
        </Suspense>
      )}
      <Button type="submit" variant="primary" disabled={busy || (captchaRequired && !captcha)}>
        {email ? "Resend Email" : "Send Email"}
      </Button>
      {resending && (
        <Button
          disabled={busy}
          onClick={() => {
            setCaptcha(undefined);
            setResending(false);
          }}
        >
          Back To Code
        </Button>
      )}
    </form>
  );
};

const MailSignInPage: FC<{ kind: MailLinkKind }> = ({ kind }) => {
  const token = useToken();
  const setup = useFetch(fetchSetup);
  const { busy, problem, run } = useAsync();
  const [link, setLink] = useState<string>();
  const [recovery, setRecovery] = useState<Recovery>();
  const [challenge, setChallenge] = useState<Challenge>();
  const abandonedSignOut = useRef<() => void>(undefined);

  useEffect(() => {
    const secret = takeMailLink(kind);
    if (secret) setLink(secret);
    return () => abandonedSignOut.current?.();
  }, [kind]);

  const title = kind === "recovery" ? "Recover Your Password" : "Sign In With Email";
  if (setup.isError) {
    return (
      <AuthCard title={title}>
        <Problem text={describe(setup.error)} />
        <Button className="mt-4" onClick={() => void setup.reload()}>
          Try Again
        </Button>
      </AuthCard>
    );
  }
  if (!setup.data) return <AppLoading />;
  const enabled =
    kind === "recovery" ? setup.data.passwordRecovery : setup.data.methods.includes("email");
  if (!enabled) {
    return (
      <AuthCard title={title}>
        <p className="mb-4">
          {kind === "recovery" && setup.data.administratorPasswordEnrollment
            ? "Ask an administrator for help setting a new password."
            : "This hub does not offer this email option."}
        </p>
        <ButtonLink to={path.signIn}>Back To Sign In</ButtonLink>
      </AuthCard>
    );
  }
  if (recovery)
    return <RecoveryPassword recovery={recovery} minimum={setup.data.passwordMinLength} />;
  if (token) {
    if (kind === "signIn" && !link) return <Navigate to={path.home} replace />;
    return (
      <AuthCard title={title}>
        <p className="mb-4">Sign out of the current account to continue.</p>
        <Button
          disabled={busy}
          onClick={() =>
            void run(async () => {
              if (link) abandonedSignOut.current = keepMailLinkForSignOut(kind, link);
              await signOut();
            })
          }
        >
          Sign Out
        </Button>
        <Problem text={problem} />
      </AuthCard>
    );
  }
  if (challenge)
    return (
      <SecondStep
        step={challenge}
        accessTokenChoice={setup.data.accessTokenChoice}
        back={() => setChallenge(undefined)}
      />
    );

  const verify = (proof: MailProof) =>
    void run(async () => {
      if (kind === "recovery") setRecovery(await redeemRecovery(proof));
      else {
        const step = await signInByEmail(proof);
        if (step) setChallenge(step);
      }
      setLink(undefined);
    });

  return (
    <AuthCard title={title}>
      {link ? (
        <div className="flex flex-col gap-4">
          <p>
            Continue using the link you opened. You can also enter the code in the original tab.
          </p>
          <Button variant="primary" disabled={busy} onClick={() => verify({ token: link })}>
            Continue
          </Button>
          <Button disabled={busy} onClick={() => setLink(undefined)}>
            Request An Email
          </Button>
        </div>
      ) : (
        <MailCodeForms
          kind={kind}
          verify={verify}
          captchaRequired={setup.data.emailCaptcha}
          busy={busy}
          run={run}
        />
      )}
      <Problem text={problem} />
      <ButtonLink className="mt-4" to={path.signIn}>
        Back To Sign In
      </ButtonLink>
    </AuthCard>
  );
};

export default MailSignInPage;
