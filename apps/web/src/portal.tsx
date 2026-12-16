import { editApp } from "@web/api/demo";
import type { App, Device, EventRecord, Workspace } from "@web/model";
import { createContext, type ReactNode, useContext, useRef, useState } from "react";

type Portal = Workspace & {
  canManage: boolean;
  notify: (message: string) => void;
  saveApp: (app: App) => Promise<boolean>;
  deleteApp: (id: string) => Promise<boolean>;
  copy: (message: string) => Promise<void>;
  review: (device: Device, approved: boolean) => void;
  record: (event: Pick<EventRecord, "action" | "device" | "outcome" | "reason">) => void;
  queueHost: (device: Device, hostname: string, address: string) => void;
  archived: Device[];
  restore: (device: Device) => void;
};
const context = createContext<Portal | null>(null);
export function usePortal() {
  const portal = useContext(context);
  if (!portal) throw new Error("Portal unavailable");
  return portal;
}
export function PortalProvider({ data, children }: { data: Workspace; children: ReactNode }) {
  const [apps, setApps] = useState(data.apps);
  const [devices, setDevices] = useState(data.devices);
  const [activity, setActivity] = useState(data.activity);
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [archived, setArchived] = useState<Device[]>([]);
  const [notice, setNotice] = useState("");
  const timer = useRef<number>(undefined);
  function notify(message: string) {
    clearTimeout(timer.current);
    setNotice(message);
    timer.current = window.setTimeout(() => setNotice(""), 3200);
  }
  async function copy(message: string) {
    try {
      await navigator.clipboard.writeText(message);
      notify("Copied to clipboard");
    } catch {
      window.prompt("Copy to clipboard", message);
    }
  }
  function record(event: Pick<EventRecord, "device" | "action" | "outcome" | "reason">) {
    setEvents((rows) => [{ ...event, person: data.person, time: "Now" }, ...rows]);
  }
  async function save(method: "PUT" | "DELETE", app: App) {
    try {
      const result = await editApp(method, app);
      setApps(result.apps);
      setActivity(result.activity);
      return true;
    } catch (error) {
      notify(error instanceof Error ? error.message : "Could not save sample data.");
      return false;
    }
  }
  function review(device: Device, approved: boolean) {
    if (device.status !== "Pending Approval") return;
    if (approved)
      setDevices((rows) =>
        rows.map((item) => (item.id === device.id ? { ...item, status: "Awaiting Report" } : item))
      );
    else {
      setArchived((rows) => [...rows, device]);
      setDevices((rows) => rows.filter((item) => item.id !== device.id));
    }
    const action = approved ? "Approved enrollment" : "Rejected enrollment";
    record({ device: device.name, action, outcome: "Done", reason: "" });
    notify(`${action} · Sample data`);
  }
  const value: Portal = {
    ...data,
    apps,
    devices,
    activity: [...events, ...activity],
    archived,
    canManage: true,
    notify,
    copy,
    review,
    record,
    queueHost(device, hostname, address) {
      if (!device.writable || device.kind !== "OpenWrt Router") return;
      const reason = "Waiting for agent confirmation";
      setDevices((rows) =>
        rows.map((row) =>
          row.id === device.id
            ? {
                ...row,
                hosts: [
                  {
                    hostname,
                    address,
                    source: "Headquarter",
                    outcome: "Queued",
                    reason,
                    time: "Now",
                  },
                  ...row.hosts,
                ],
              }
            : row
        )
      );
      record({
        action: `Add host entry ${hostname}`,
        device: device.name,
        outcome: "Queued",
        reason,
      });
      notify("Queued · Sample change only");
    },
    restore(device) {
      setArchived((items) => items.filter((row) => row.id !== device.id));
      setDevices((items) => [...items, device]);
    },
    saveApp: (app) => save("PUT", app),
    async deleteApp(id) {
      const app = apps.find((row) => row.id === id);
      return app ? save("DELETE", app) : false;
    },
  };
  return (
    <context.Provider value={value}>
      {children}
      {notice && (
        <div role="status" className="toast">
          {notice}
        </div>
      )}
    </context.Provider>
  );
}
export function download(name: string, text: string) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}
export function csv(name: string, rows: string[][]) {
  download(
    name,
    rows
      .map((row) =>
        row
          .map((cell) => `"${/^[=+@\-\t\r]/.test(cell) ? "'" : ""}${cell.replaceAll('"', '""')}"`)
          .join(",")
      )
      .join("\r\n")
  );
}

export function usePreference<T>(key: string, initial: T): [T, (value: T) => void] {
  const name = `hq:${key}`;
  const [value, setValue] = useState<T>(() => {
    try {
      return JSON.parse(localStorage.getItem(name) ?? "null") ?? initial;
    } catch {
      return initial;
    }
  });
  return [
    value,
    (next) => {
      setValue(next);
      localStorage.setItem(name, JSON.stringify(next));
    },
  ];
}
