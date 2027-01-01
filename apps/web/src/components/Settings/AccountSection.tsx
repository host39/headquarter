import { useQuery } from "@tanstack/react-query";
import { ApiError, describe } from "@web/api/client";
import {
  changeName,
  changePassword,
  endSession,
  fetchSessions,
  fetchSetup,
} from "@web/auth/account";
import { stepUp } from "@web/auth/mfa";
import { ROLES, useToken, useUser } from "@web/auth/session";
import { getToken } from "@web/auth/token";
import { securityKeyStepUp, supportsPasskeys } from "@web/auth/webauthn";
import { Button } from "@web/components/Button/Button";
import { Card, Fact } from "@web/components/Card/Card";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Field } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { Pill } from "@web/components/Pill";
import { AccountMfa } from "@web/components/Settings/AccountMfa";
import { VerifiedEmail } from "@web/components/Settings/VerifiedEmail";
import { notify } from "@web/components/Shell/Notices";
import { Loaded } from "@web/components/Suspense/Loaded";
import { PinSettings } from "@web/features/app-pins/PinSettings";
import { useChange } from "@web/hooks/useChange";
import { ago } from "@web/lib/time";
import { type FC, useState } from "react";

export const AccountSection: FC = () => {
  const user = useUser();
  const [editing, setEditing] = useState<"name" | "password">();
  const sessions = useQuery({ queryKey: ["sessions"], queryFn: fetchSessions });
  const end = useChange(endSession, ["sessions"]);
  const close = () => setEditing(undefined);
  return (
    <>
      <Card
        title="Account"
        padded
        className="max-w-2xl"
        actions={
          <>
            <Button small onClick={() => setEditing("name")}>
              Change Name
            </Button>
            <Button small onClick={() => setEditing("password")}>
              Change Password
            </Button>
          </>
        }
      >
        <Fact name="Name">{user.displayName || "None"}</Fact>
        <Fact name="Username">{user.username}</Fact>
        <Fact name="Role">{ROLES[user.role]}</Fact>
      </Card>
      <VerifiedEmail />
      <AccountMfa />
      <PinSettings />
      <Card title="Signed In On" padded className="max-w-2xl">
        <Loaded of={sessions}>
          <ul>
            {sessions.data?.map((session) => (
              <li key={session.id} className="list-row">
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium" title={session.userAgent}>
                    {browserName(session.userAgent)}
                  </span>
                  <span className="block text-[13px] text-muted">
                    {[session.ip, `Active ${ago(session.lastUsedAt)}`].filter(Boolean).join(" · ")}
                  </span>
                </span>
                {session.current ? (
                  <Pill tone="up">This Browser</Pill>
                ) : (
                  <Button small disabled={end.isPending} onClick={() => end.mutate(session.id)}>
                    Sign Out
                  </Button>
                )}
              </li>
            ))}
          </ul>
        </Loaded>
      </Card>
      {editing === "name" && <NameDialog name={user.displayName ?? ""} onClose={close} />}
      {editing === "password" && <PasswordDialog onClose={close} />}
    </>
  );
};

/** `Firefox On Linux`, as far as the browser says. */
function browserName(agent: string): string {
  if (!agent) return "Unknown";
  const browser = [
    ["Edg/", "Edge"],
    ["Firefox/", "Firefox"],
    ["Chrome/", "Chrome"],
    ["Safari/", "Safari"],
  ].find(([mark = ""]) => agent.includes(mark))?.[1];
  const system = ["Android", "iPhone", "iPad", "Windows", "Mac", "Linux"].find((name) =>
    agent.includes(name)
  );
  if (!browser) return agent;
  return system ? `${browser} On ${system}` : browser;
}

const NameDialog: FC<{ name: string; onClose: () => void }> = ({ name, onClose }) => {
  const [next, setNext] = useState(name);
  const save = useChange(() => changeName(next), ["me", "people"], { quiet: true });
  return (
    <Dialog
      title="Change Name"
      onClose={onClose}
      onSubmit={() => save.mutate(undefined, { onSuccess: onClose })}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={save.isPending}>
            Save Changes
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <Field
          label="Name"
          value={next}
          autoComplete="name"
          required
          onChange={(event) => setNext(event.currentTarget.value)}
        />
        <Problem text={save.error && describe(save.error)} />
      </div>
    </Dialog>
  );
};

const PasswordDialog: FC<{ onClose: () => void }> = ({ onClose }) => {
  const user = useUser();
  const activeSession = useToken();
  const [session] = useState(activeSession);
  const [factor, setFactor] = useState("");
  const [needsFactor, setNeedsFactor] = useState(false);
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const setup = useQuery({ queryKey: ["setup"], queryFn: fetchSetup });
  const minLength = setup.data?.passwordMinLength;
  const save = useChange(
    async (minimum: number) => {
      if (!session || getToken() !== session)
        throw new Error("Your sign-in changed. Reopen Account Settings.");
      if (needsFactor) {
        setFactor("");
        await stepUp(factor);
        if (getToken() !== session)
          throw new Error("Your sign-in changed. Reopen Account Settings.");
        setNeedsFactor(false);
      }
      return changePassword(user.username, current, next, minimum);
    },
    ["me", "passkeys", "sessions"],
    { quiet: true }
  );
  const canUseKey = user.mfa?.factors.includes("webauthn") && supportsPasskeys();
  const verifyKey = useChange(
    async () => {
      if (!session || getToken() !== session)
        throw new Error("Your sign-in changed. Reopen Account Settings.");
      await securityKeyStepUp();
      if (getToken() !== session) throw new Error("Your sign-in changed. Reopen Account Settings.");
      setNeedsFactor(false);
      save.reset();
    },
    ["me"],
    { quiet: true }
  );
  return (
    <Dialog
      title="Change Password"
      onClose={onClose}
      onSubmit={() => {
        if (minLength === undefined) return;
        save.mutate(minLength, {
          onError: (error) => {
            if (error instanceof ApiError && error.code === "STEP_UP_REQUIRED")
              setNeedsFactor(true);
          },
          onSuccess: ({ signInEmail, passkeysEnded }) => {
            const changed = signInEmail
              ? `Password changed. ${signInEmail} can still sign in. Remove it under Verified Email if you don’t recognize it.`
              : "Password Changed";
            notify(changed);
            if (passkeysEnded) notify("Register new sign-in passkeys in Account Settings.");
            onClose();
          },
        });
      }}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            type="submit"
            variant="primary"
            disabled={save.isPending || verifyKey.isPending || minLength === undefined}
          >
            Change Password
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <Field
          label="Current Password"
          type="password"
          autoComplete="current-password"
          required
          value={current}
          onChange={(event) => setCurrent(event.currentTarget.value)}
        />
        {needsFactor && (
          <Field
            label="Authenticator Or Recovery Code"
            autoComplete="one-time-code"
            value={factor}
            required
            onChange={(event) => setFactor(event.currentTarget.value)}
          />
        )}
        {needsFactor && canUseKey && (
          <Button
            disabled={save.isPending || verifyKey.isPending}
            onClick={() => verifyKey.mutate()}
          >
            Verify With A Security Key
          </Button>
        )}
        <Field
          label={
            minLength === undefined
              ? "New Password"
              : `New Password (${minLength} Characters Or More)`
          }
          type="password"
          autoComplete="new-password"
          minLength={minLength}
          required
          value={next}
          onChange={(event) => setNext(event.currentTarget.value)}
        />
        <Problem
          text={
            (setup.error && describe(setup.error)) ||
            (verifyKey.error && describe(verifyKey.error)) ||
            (save.error && describe(save.error))
          }
        />
        {setup.isError && <Button onClick={() => void setup.refetch()}>Try Again</Button>}
      </div>
    </Dialog>
  );
};
