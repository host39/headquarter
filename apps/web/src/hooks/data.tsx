import type { DeviceDto, HistoryRange, TelemetryDto } from "@headquarter/contracts";
import { hasRole, type UserResponse } from "@rsauth/contracts";
import { fetchApps } from "@web/api/apps";
import {
  fetchCommands,
  fetchDevices,
  fetchHistory,
  fetchReleases,
  fetchTelemetry,
} from "@web/api/devices";
import { fetchPeople } from "@web/auth/account";
import { isAdministrator, useToken, useUser } from "@web/auth/session";
import { type FetchOptions, type Read, retryRead, useFetch } from "@web/hooks/useFetch";
import { createContext, type ReactNode, useCallback, useContext, useEffect, useState } from "react";

/** How often what devices report is asked for again. */
export const REFRESH_MS = 30_000;

function useShared<T>(read: Read<T>, { enabled = true, ...options }: FetchOptions) {
  const [readers, setReaders] = useState(0);
  const subscribe = useCallback(() => {
    setReaders((count) => count + 1);
    return () => setReaders((count) => count - 1);
  }, []);
  return { result: useFetch(read, { ...options, enabled: enabled && readers > 0 }), subscribe };
}

type Shared<T> = ReturnType<typeof useShared<T>>;

const SharedData = createContext<{
  active: ReturnType<typeof useFetch<DeviceDto[]>>;
  archived: Shared<DeviceDto[]>;
  apps: Shared<Awaited<ReturnType<typeof fetchApps>>>;
  people: Shared<UserResponse[]>;
  reports: Shared<Reports>;
} | null>(null);

export function SharedDataProvider({
  user,
  children,
}: {
  user: UserResponse;
  children: ReactNode;
}) {
  const active = useFetch((signal) => fetchDevices(false, signal), {
    topic: "devices",
    pollMs: REFRESH_MS,
  });
  const archived = useShared((signal) => fetchDevices(true, signal), {
    topic: "devices",
    pollMs: REFRESH_MS,
  });
  const session = useToken();
  const apps = useShared(
    (signal) => fetchApps(session === null ? { anonymous: true, signal } : { session, signal }),
    { topic: "apps", pollMs: REFRESH_MS, enabled: session !== null }
  );
  const people = useShared(fetchPeople, { topic: "people", enabled: isAdministrator(user) });
  const reports = useReportRead(active.data, user);
  return <SharedData value={{ active, archived, apps, people, reports }}>{children}</SharedData>;
}

function useData() {
  const data = useContext(SharedData);
  if (!data) throw new Error("This screen needs signed-in data.");
  return data;
}

function useSharedRead<T>({ result, subscribe }: Shared<T>) {
  useEffect(subscribe, [subscribe]);
  return result;
}

export function useDevices(archived = false) {
  const data = useData();
  const subscribe = archived ? data.archived.subscribe : undefined;
  useEffect(() => subscribe?.(), [subscribe]);
  return archived ? data.archived.result : data.active;
}

/** Managers see that someone else's device exists, and nothing it reports. */
const canRead = (user: UserResponse, device: DeviceDto) =>
  isAdministrator(user) || device.ownerId === user.id;

export function useReads(): (device: DeviceDto) => boolean {
  const user = useUser();
  return useCallback((device) => canRead(user, device), [user]);
}

export function useTelemetry(id: string, enabled = true) {
  return useFetch((signal) => fetchTelemetry(id, signal), {
    key: [id],
    topic: "devices",
    pollMs: REFRESH_MS,
    enabled,
  });
}

const REPORT_TIMEOUT_MS = 15_000;

type Reports = { reports: Map<string, TelemetryDto>; failed: boolean };

/** Read the devices this person may see together, keeping old reports if one read fails. */
function useReportRead(devices: DeviceDto[] | undefined, user: UserResponse) {
  const wanted =
    devices
      ?.filter((device) => device.state === "active" && canRead(user, device))
      .map(({ id }) => id)
      .sort() ?? [];
  return useShared(
    async (signal, previous: Reports | undefined, publish) => {
      const reports = new Map(previous?.reports);
      let failed = false;
      await Promise.all(
        wanted.map(async (id) => {
          const deadline = new AbortController();
          const timer = window.setTimeout(() => deadline.abort(), REPORT_TIMEOUT_MS);
          const reportSignal = AbortSignal.any([signal, deadline.signal]);
          try {
            reports.set(id, await retryRead(() => fetchTelemetry(id, reportSignal), reportSignal));
          } catch {
            failed = true;
          } finally {
            window.clearTimeout(timer);
          }
          publish({ reports: new Map(reports), failed });
        })
      );
      return { reports, failed };
    },
    { key: [wanted], topic: "devices", pollMs: REFRESH_MS, enabled: wanted.length > 0 }
  );
}

const NO_REPORTS: Reports = { reports: new Map(), failed: false };

export function useReports(): Reports {
  return useSharedRead(useData().reports).data ?? NO_REPORTS;
}

export function useApps() {
  return useSharedRead(useData().apps);
}

export function useReleases() {
  const enabled = isAdministrator(useUser());
  return useFetch(fetchReleases, { enabled });
}

/** The accounts, which only administrators may list. */
export function usePeople() {
  return useSharedRead(useData().people);
}

/** Anyone may pick any display name, so the username always goes with it. */
const nameOf = ({ displayName, username }: UserResponse) =>
  displayName && displayName !== username ? `${displayName} (${username})` : username;

/** Answers the name of an account id; people who may not list accounts only see their own. */
export function usePersonName(): (id: unknown) => string {
  const user = useUser();
  const { data } = usePeople();
  return useCallback(
    (id) => {
      if (id === user.id) return nameOf(user);
      const person = data?.find((other) => other.id === id);
      if (person) return nameOf(person);
      return hasRole(user.role, "administrator") ? "Deleted Account" : "Someone Else";
    },
    [user, data]
  );
}

export function useHistory(id: string, field: string, range: HistoryRange, enabled = true) {
  return useFetch((signal) => fetchHistory(id, field, range, signal), {
    key: [id, field, range],
    topic: "devices",
    pollMs: REFRESH_MS * 2,
    enabled,
  });
}

/** The newest changes sent to a device. */
export function useCommands(id: string, enabled = true) {
  return useFetch((signal) => fetchCommands(id, signal), {
    key: [id],
    topic: "commands",
    pollMs: REFRESH_MS,
    enabled,
  });
}
