import { USER_ROLES, type UserResponse, type UserRole } from "@rsauth/contracts";

import { describe } from "@web/api/client";
import { approve, changePerson, deletePerson, invite, resetPassword } from "@web/auth/account";
import { ROLES, useUser } from "@web/auth/session";
import { Button } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { Confirm } from "@web/components/Dialog/Confirm";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Field, Select } from "@web/components/Form/Controls";
import { CopyText } from "@web/components/Form/CopyText";
import { Problem } from "@web/components/Form/Problem";
import { Menu, type MenuItem } from "@web/components/Menu/Menu";
import { Pill } from "@web/components/Pill";
import { Avatar } from "@web/components/Shell/Logo";
import { Loaded } from "@web/components/Suspense/Loaded";
import { DataTable } from "@web/components/Table/DataTable";
import { usePeople } from "@web/hooks/data";
import { useChange } from "@web/hooks/useChange";
import { initials } from "@web/lib/text";
import path from "@web/routes/path";
import { type FC, useState } from "react";
import { LuCheck, LuKeyRound, LuTrash2, LuUserCheck, LuUserX } from "react-icons/lu";

const nameOf = ({ displayName, username }: UserResponse) => displayName || username;

type Asking = { what: "reset" | "delete"; person: UserResponse };

const State: FC<{ person: UserResponse }> = ({ person }) => {
  if (person.pending) return <Pill tone="accent">Waiting For Approval</Pill>;
  return person.disabled ? <Pill>Disabled</Pill> : <Pill tone="up">Active</Pill>;
};

export const PeopleSection: FC = () => {
  const self = useUser();
  const people = usePeople();
  const [inviting, setInviting] = useState(false);
  const [asking, setAsking] = useState<Asking>();
  /** The token of a link that sets a password. It is shown once. */
  const [enrollment, setEnrollment] = useState<{
    enrollment: string;
    signInEmail?: string;
    passkeysEnded?: number;
  }>();
  const change = useChange(
    ({ id, ...changes }: { id: string; role?: UserRole; disabled?: boolean }) =>
      changePerson(id, changes),
    ["people"]
  );
  const accept = useChange(approve, ["people"]);
  const remove = useChange(deletePerson, ["people", "devices"], { quiet: true });

  const actions = (person: UserResponse): MenuItem[] => {
    const { id, disabled } = person;
    const deletion: MenuItem = {
      label: "Delete Account",
      icon: <LuTrash2 aria-hidden />,
      action: () => setAsking({ what: "delete", person }),
      apart: true,
      danger: true,
    };
    if (person.pending) {
      const acceptance = {
        label: "Approve",
        icon: <LuCheck aria-hidden />,
        action: () => accept.mutate(id),
      };
      return [acceptance, deletion];
    }
    return [
      ...USER_ROLES.filter((role) => role !== person.role).map((role) => ({
        label: `Make ${ROLES[role]}`,
        icon: <LuUserCheck aria-hidden />,
        action: () => change.mutate({ id, role }),
      })),
      {
        label: "New Password Link",
        icon: <LuKeyRound aria-hidden />,
        action: () => setAsking({ what: "reset", person }),
      },
      {
        label: disabled ? "Enable" : "Disable",
        icon: disabled ? <LuUserCheck aria-hidden /> : <LuUserX aria-hidden />,
        action: () => change.mutate({ id, disabled: !disabled }),
      },
      deletion,
    ];
  };
  const menu = (person: UserResponse) =>
    person.id === self.id ? (
      <span className="px-2 text-[13px] text-muted">You</span>
    ) : (
      <Menu label={`Actions For ${nameOf(person)}`} items={actions(person)} />
    );
  const rows = people.data ?? [];

  return (
    <Card
      title="Users And Roles"
      actions={
        <Button small variant="primary" onClick={() => setInviting(true)}>
          Invite Someone
        </Button>
      }
    >
      <Loaded of={people}>
        <DataTable
          rows={rows}
          rowKey={({ id }) => id}
          columns={[
            {
              label: "Name",
              cell: (person) => (
                <span className="flex items-center gap-3">
                  <Avatar letters={initials(nameOf(person))} />
                  <span>
                    <span className="block text-sm font-medium">{nameOf(person)}</span>
                    <span className="block text-xs text-muted">{person.username}</span>
                  </span>
                </span>
              ),
            },
            { label: "Role", cell: ({ role }) => ROLES[role] },
            { label: "Status", cell: (person) => <State person={person} /> },
            { label: "", className: "text-right", cell: menu },
          ]}
          card={(person) => (
            <div className="flex items-center gap-3">
              <Avatar letters={initials(nameOf(person))} />
              <div className="min-w-0 flex-1">
                <p className="truncate font-medium">{nameOf(person)}</p>
                <p className="text-[13px] text-muted">{ROLES[person.role]}</p>
              </div>
              {(person.pending || person.disabled) && <State person={person} />}
              {menu(person)}
            </div>
          )}
        />
      </Loaded>
      {inviting && (
        <InviteDialog
          onClose={() => setInviting(false)}
          onInvited={(token) => {
            setInviting(false);
            setEnrollment({ enrollment: token });
          }}
        />
      )}
      {enrollment && (
        <Dialog
          title="Password Link"
          onClose={() => setEnrollment(undefined)}
          footer={
            <Button variant="primary" onClick={() => setEnrollment(undefined)}>
              Done
            </Button>
          }
        >
          <CopyText
            label="Link (Shown Once)"
            text={`${window.location.origin}${path.enroll}#${enrollment.enrollment}`}
          />
          <p className="mt-3 text-[13px] text-muted">
            Give it only to this person. It works once and sets the password.
          </p>
          {enrollment.signInEmail && (
            <p className="mt-3 text-[13px] text-muted">
              {enrollment.signInEmail} can still sign in by email after this reset.
            </p>
          )}
          {Boolean(enrollment.passkeysEnded) && (
            <p className="mt-3 text-[13px] text-muted">
              This reset revoked sign-in passkeys. The account holder can register replacements
              after signing in.
            </p>
          )}
        </Dialog>
      )}
      {asking?.what === "reset" && (
        <Confirm
          title="New Password Link"
          action="Create Link"
          onClose={() => setAsking(undefined)}
          onConfirm={async () => setEnrollment(await resetPassword(asking.person.id))}
        >
          {nameOf(asking.person)} ({asking.person.username}) is signed out everywhere, and the
          current password stops working.
        </Confirm>
      )}
      {asking?.what === "delete" && (
        <Confirm
          title="Delete Account"
          action="Delete"
          onClose={() => setAsking(undefined)}
          onConfirm={() => remove.mutateAsync(asking.person.id)}
        >
          The devices of {nameOf(asking.person)} ({asking.person.username}) stay and have no owner
          until you choose one.
        </Confirm>
      )}
    </Card>
  );
};

type InviteDialogProps = { onClose: () => void; onInvited: (enrollment: string) => void };

const InviteDialog: FC<InviteDialogProps> = ({ onClose, onInvited }) => {
  const [name, setName] = useState("");
  const [username, setUsername] = useState("");
  const [role, setRole] = useState<UserRole>("user");
  const send = useChange(() => invite(username, name, role), ["people"], { quiet: true });
  return (
    <Dialog
      title="Invite Someone"
      onClose={onClose}
      onSubmit={() => send.mutate(undefined, { onSuccess: onInvited })}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={send.isPending}>
            Create Link
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <Field
          label="Name"
          value={name}
          required
          onChange={(event) => setName(event.currentTarget.value)}
        />
        <Field
          label="Username"
          value={username}
          required
          autoCapitalize="none"
          onChange={(event) => setUsername(event.currentTarget.value)}
        />
        <Select
          label="Role"
          value={role}
          options={USER_ROLES.map((entry) => [entry, ROLES[entry]])}
          onChange={setRole}
        />
        <Problem text={send.error && describe(send.error)} />
      </div>
    </Dialog>
  );
};
