// The queries the screens share. Each screen asks for what it shows and gets it from one cache.

import type { DeviceDto, HistoryRange, TelemetryDto } from "@headquarter/contracts";
import { hasRole, type UserResponse } from "@rsauth/contracts";
import { useQueries, useQuery } from "@tanstack/react-query";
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
import { useCallback } from "react";

/** How often what devices report is asked for again. */
export const REFRESH_MS = 30_000;

export function useDevices(archived = false) {
  return useQuery({
    queryKey: ["devices", archived ? "archived" : "active"],
    queryFn: () => fetchDevices(archived),
    refetchInterval: REFRESH_MS,
  });
}

/** Managers see that someone else's device exists, and nothing it reports. */
export function useReads(): (device: DeviceDto) => boolean {
  const user = useUser();
  return useCallback((device) => isAdministrator(user) || device.ownerId === user.id, [user]);
}

const telemetryQuery = (id: string) => ({
  queryKey: ["devices", id, "telemetry"],
  queryFn: () => fetchTelemetry(id),
  refetchInterval: REFRESH_MS,
});

export function useTelemetry(id: string, enabled = true) {
  return useQuery({ ...telemetryQuery(id), enabled });
}

/** What each device reported last, by its id. */
export function useReports(devices: DeviceDto[] | undefined): Map<string, TelemetryDto> {
  const reads = useReads();
  const wanted = devices?.filter((device) => device.state === "active" && reads(device)) ?? [];
  return useQueries({
    queries: wanted.map(({ id }) => telemetryQuery(id)),
    combine: (results) =>
      new Map(results.flatMap(({ data }) => (data ? [[data.deviceId, data] as const] : []))),
  });
}

/** Whether a report that should be there could not be loaded. */
export function useReportsFailed(devices: DeviceDto[]): boolean {
  const reads = useReads();
  const wanted = devices.filter((device) => device.state === "active" && reads(device));
  return useQueries({
    queries: wanted.map(({ id }) => telemetryQuery(id)),
    combine: (results) => results.some((result) => result.isError),
  });
}

export function useApps() {
  const session = useToken();
  return useQuery({
    queryKey: ["apps", session],
    queryFn: ({ signal }) => fetchApps({ session: session ?? undefined, signal }),
    enabled: session !== null,
    refetchInterval: REFRESH_MS,
  });
}

export function useReleases() {
  const enabled = isAdministrator(useUser());
  return useQuery({ queryKey: ["releases"], queryFn: fetchReleases, enabled });
}

/** The accounts, which only administrators may list. */
export function usePeople() {
  const enabled = isAdministrator(useUser());
  return useQuery({ queryKey: ["people"], queryFn: fetchPeople, enabled });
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
  return useQuery({
    queryKey: ["devices", id, "history", field, range],
    queryFn: () => fetchHistory(id, field, range),
    refetchInterval: REFRESH_MS * 2,
    enabled,
  });
}

/** The newest changes sent to a device. */
export function useCommands(id: string, enabled = true) {
  return useQuery({
    queryKey: ["commands", id],
    queryFn: () => fetchCommands(id),
    refetchInterval: REFRESH_MS,
    enabled,
  });
}
