import { isAdministrator, useUser } from "@web/auth/session";
import { Dialog } from "@web/components/Dialog/Dialog";
import type { FC } from "react";

type Group = { name: string; keys: [name: string, keys: string][] };

const GENERAL: Group = {
  name: "General",
  keys: [
    ["Search", "Ctrl K"],
    ["Keyboard Shortcuts", "?"],
    ["Close", "Esc"],
  ],
};

const PLACES: Group = {
  name: "Go To",
  keys: [
    ["Home", "G H"],
    ["Devices", "G D"],
    ["Apps", "G A"],
    ["Logs", "G L"],
    ["Settings", "G S"],
  ],
};

const DEVICES: Group = {
  name: "Devices",
  keys: [
    ["Filter", "F"],
    ["Next Row", "J"],
    ["Previous Row", "K"],
    ["Open Row", "Enter"],
    ["Copy SSH Command", "C"],
  ],
};

const CHANGES: Group = {
  name: "Changes",
  keys: [
    ["Enroll Device", "E"],
    ["Approve Device", "A"],
    ["Reject Device", "R"],
    ["New Change", "N"],
  ],
};

const DOCS = "https://github.com/host39/headquarter#readme";

export const ShortcutsDialog: FC<{ onClose: () => void }> = ({ onClose }) => {
  const groups = [GENERAL, PLACES, DEVICES];
  if (isAdministrator(useUser())) groups.push(CHANGES);
  return (
    <Dialog
      title="Keyboard Shortcuts"
      onClose={onClose}
      wide
      footer={
        <a href={DOCS} target="_blank" rel="noreferrer" className="text-link mr-auto">
          Documentation
        </a>
      }
    >
      <div className="grid gap-x-10 gap-y-5 md:grid-cols-2">
        {groups.map(({ name, keys }) => (
          <section key={name}>
            <h3 className="mb-1 text-xs font-medium text-muted">{name}</h3>
            <dl>
              {keys.map(([action, combination]) => (
                <div key={action} className="list-row min-h-9 justify-between py-1.5">
                  <dt>{action}</dt>
                  <dd className="flex gap-1">
                    {combination.split(" ").map((key) => (
                      <kbd
                        key={key}
                        className="min-w-6 rounded border border-line bg-raised px-1.5 py-0.5 text-center font-sans text-xs"
                      >
                        {key}
                      </kbd>
                    ))}
                  </dd>
                </div>
              ))}
            </dl>
          </section>
        ))}
      </div>
    </Dialog>
  );
};
