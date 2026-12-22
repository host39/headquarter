import { isAdministrator, useUser } from "@web/auth/session";
import { AppIcon } from "@web/components/App/AppIcon";
import { DeviceIcon } from "@web/components/Device/DeviceIcon";
import { useOpen } from "@web/components/Shell/ShellContext";
import { useApps, useDevices, useReports } from "@web/hooks/data";
import { DEVICE_STATUSES, kindName, statusOf } from "@web/lib/devices";
import { addresses } from "@web/lib/fields";
import { hostOf } from "@web/lib/text";
import path, { devicePath } from "@web/routes/path";
import {
  type FC,
  type KeyboardEvent,
  type ReactNode,
  useEffect,
  useId,
  useRef,
  useState,
} from "react";
import { LuArrowUp, LuCheck, LuPlus, LuSearch, LuSettings } from "react-icons/lu";
import { useNavigate } from "react-router-dom";

type Result = {
  id: string;
  group: "Devices" | "Apps" | "Actions";
  name: string;
  note?: string;
  icon: ReactNode;
  run: () => void;
};

const PER_GROUP = 6;

function useResults(words: string, close: () => void): Result[] {
  const administrator = isAdministrator(useUser());
  const devices = useDevices().data ?? [];
  const reports = useReports(devices);
  const apps = useApps().data ?? [];
  const navigate = useNavigate();
  const open = useOpen();
  const go = (to: string) => () => {
    close();
    navigate(to);
  };
  const tile = (icon: ReactNode) => <span className="device-tile">{icon}</span>;

  const results: Result[] = [];
  for (const device of devices) {
    const report = reports.get(device.id);
    const status = DEVICE_STATUSES[statusOf(device)];
    const details = [kindName(device, report), addresses(report)[0], status];
    results.push({
      id: `device-${device.id}`,
      group: "Devices",
      name: device.name,
      note: details.filter(Boolean).join(" · "),
      icon: <DeviceIcon device={device} report={report} />,
      run: go(devicePath(device.id)),
    });
    if (administrator && device.state === "pending") {
      results.push({
        id: `approve-${device.id}`,
        group: "Actions",
        name: `Approve ${device.name}`,
        icon: tile(<LuCheck aria-hidden />),
        run: go(devicePath(device.id)),
      });
    }
    if (administrator && device.state === "active" && device.details?.needsUpdate) {
      results.push({
        id: `update-${device.id}`,
        group: "Actions",
        name: `Update Agent On ${device.name}`,
        icon: tile(<LuArrowUp aria-hidden />),
        run: () => open({ what: "change", kind: "agent.update", deviceId: device.id }),
      });
    }
  }
  for (const app of apps) {
    results.push({
      id: `app-${app.key}`,
      group: "Apps",
      name: app.name,
      note: hostOf(app.address),
      icon: <AppIcon app={app} />,
      run: go(`${path.apps}?app=${encodeURIComponent(app.key)}`),
    });
  }
  if (administrator) {
    results.push({
      id: "enroll",
      group: "Actions",
      name: "Enroll Device",
      icon: tile(<LuPlus aria-hidden />),
      run: () => open({ what: "enroll" }),
    });
  }
  results.push({
    id: "settings",
    group: "Actions",
    name: "Settings",
    icon: tile(<LuSettings aria-hidden />),
    run: go(path.settings),
  });

  const wanted = words.toLowerCase().split(/\s+/).filter(Boolean);
  const found = results.filter(({ name, note = "" }) => {
    const text = `${name} ${note}`.toLowerCase();
    return wanted.every((word) => text.includes(word));
  });
  return (["Devices", "Apps", "Actions"] as const).flatMap((group) =>
    found.filter((result) => result.group === group).slice(0, PER_GROUP)
  );
}

/** Finds devices, apps and actions by their words. */
export const SearchDialog: FC<{ onClose: () => void }> = ({ onClose }) => {
  const dialog = useRef<HTMLDialogElement>(null);
  const list = useId();
  const [words, setWords] = useState("");
  const [chosen, setChosen] = useState(0);
  const results = useResults(words, onClose);
  const current = results[Math.min(chosen, results.length - 1)];

  useEffect(() => {
    const element = dialog.current;
    element?.showModal();
    return () => element?.close();
  }, []);

  const onKeyDown = (event: KeyboardEvent) => {
    const by = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (by && results.length > 0) {
      event.preventDefault();
      const next = (chosen + by + results.length) % results.length;
      setChosen(next);
      document.getElementById(`${list}-${results[next]?.id}`)?.scrollIntoView({ block: "nearest" });
    }
    if (event.key === "Enter") {
      event.preventDefault();
      current?.run();
    }
  };

  return (
    <dialog
      ref={dialog}
      aria-label="Search"
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
      onKeyDown={onKeyDown}
      className="mx-auto mt-[8dvh] mb-auto w-[calc(100%-2rem)] max-w-2xl overflow-hidden rounded-2xl border border-line bg-surface p-0 text-fg shadow-xl backdrop:bg-[#23303a]/45 md:mt-[14dvh]"
    >
      <div className="flex max-h-[80dvh] flex-col">
        <div className="flex h-14 shrink-0 items-center gap-3 border-b border-divider px-4">
          <LuSearch aria-hidden className="text-base text-muted" />
          <input
            type="text"
            role="combobox"
            aria-label="Search Devices, Apps And Actions"
            aria-expanded="true"
            aria-controls={list}
            aria-activedescendant={current && `${list}-${current.id}`}
            autoFocus
            placeholder="Search"
            value={words}
            onChange={(event) => {
              setWords(event.currentTarget.value);
              setChosen(0);
            }}
            className="h-full min-w-0 flex-1 bg-transparent text-base outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="rounded border border-line px-1.5 py-0.5 text-[11px] text-muted"
          >
            Esc
          </button>
        </div>
        <div id={list} role="listbox" aria-label="Results" className="overflow-y-auto p-2">
          {results.map((result, index) => (
            <div key={result.id}>
              {result.group !== results[index - 1]?.group && (
                <p role="presentation" className="px-2 pt-2 pb-1 text-xs text-muted">
                  {result.group}
                </p>
              )}
              <div
                id={`${list}-${result.id}`}
                role="option"
                tabIndex={-1}
                aria-selected={result === current}
                onClick={result.run}
                onKeyDown={undefined}
                onPointerMove={() => setChosen(index)}
                className="flex min-h-12 cursor-pointer items-center gap-3 rounded-lg px-2 py-1.5 aria-selected:bg-accent-tint"
              >
                {result.icon}
                <span className="min-w-0">
                  <span className="block truncate font-medium">{result.name}</span>
                  {result.note && (
                    <span className="block truncate text-[13px] text-muted">{result.note}</span>
                  )}
                </span>
              </div>
            </div>
          ))}
          {results.length === 0 && <p className="py-10 text-center text-muted">Nothing Found</p>}
        </div>
      </div>
    </dialog>
  );
};
