import type { LogLevel } from "@headquarter/contracts";
import { fetchLogs, LOG_LIMIT, type LogsQuery } from "@web/api/logs";
import { isAdministrator, useUser } from "@web/auth/session";
import { Button, ButtonLink } from "@web/components/Button/Button";
import { Volume } from "@web/components/Chart/Volume";
import { Filter, FilterBar } from "@web/components/Filter/FilterBar";
import { PageHeader } from "@web/components/Layout/PageHeader";
import { LiveButton } from "@web/components/Logs/LiveButton";
import { LogTable } from "@web/components/Logs/LogTable";
import { Loaded } from "@web/components/Suspense/Loaded";
import { useApps, useDevices } from "@web/hooks/data";
import { useChange } from "@web/hooks/useChange";
import { useFetch } from "@web/hooks/useFetch";
import { useQueryState } from "@web/hooks/useQueryState";
import { hasLogs } from "@web/lib/devices";
import { download, fileName, oneLine } from "@web/lib/download";
import { DEFAULT_TIME, LOG_TIMES, LOGS_EMPTY, MINIMUMS, timeName } from "@web/lib/logs";
import { useRowKeys } from "@web/lib/shortcuts";
import { count } from "@web/lib/text";
import { when } from "@web/lib/time";
import { type FC, useDeferredValue, useState } from "react";
import { LuDownload, LuSettings } from "react-icons/lu";

const LIVE_MS = 3000;
const STEP = 200;

/** The filters in the address, and what they ask the hub for. */
function useLogFilters() {
  const { get, set } = useQueryState();
  const [from, to] = [get("from"), get("to")];
  const chosen = Date.parse(from) < Date.parse(to);
  const time = LOG_TIMES.some(([key]) => key === get("time")) ? get("time") : DEFAULT_TIME;
  const [kind, source] = get("source").split(/:(.*)/);
  const filters: LogsQuery = {
    minimum: Object.hasOwn(MINIMUMS, get("level")) ? (get("level") as LogLevel) : "info",
    device: kind === "device" ? source : undefined,
    app: kind === "app" ? source : undefined,
    search: useDeferredValue(get("search")),
  };
  const span = () => {
    if (chosen) return { from: Date.parse(from), to: Date.parse(to) };
    const now = Date.now();
    const length = LOG_TIMES.find(([key]) => key === time)?.[2] ?? 0;
    return { from: now - length, to: now };
  };
  const words = chosen ? `${when(from)} To ${when(to)}` : `In The ${timeName(time)}`;
  const during = chosen ? `${from} ${to}` : time;
  return { get, set, chosen, filters, span, during, words };
}

const LogsPage: FC = () => {
  const administrator = isAdministrator(useUser());
  const devices = useDevices().data ?? [];
  const apps = useApps().data ?? [];
  const { get, set, chosen, filters, span, during, words } = useLogFilters();
  const [live, setLive] = useState(false);
  const [limit, setLimit] = useState(STEP);
  useRowKeys();

  const read = async (most: number, signal?: AbortSignal) => {
    const { from, to } = span();
    const query = {
      ...filters,
      from: new Date(from).toISOString(),
      to: new Date(to).toISOString(),
      limit: most,
    };
    return { ...(await fetchLogs(query, signal)), from, to };
  };
  const logs = useFetch((signal) => read(limit, signal), {
    key: [filters, during, limit],
    pollMs: live && !chosen && LIVE_MS,
    keep: "hub logs",
  });
  const save = useChange(async (_input: undefined, signal) => {
    const { lines } = await read(LOG_LIMIT, signal);
    const nameOf = (id: string) => devices.find((device) => device.id === id)?.name ?? id;
    const rows = lines
      .toReversed()
      .map(({ time, level, deviceId, source, name, message }) =>
        [time, level, nameOf(deviceId), source, name, message].map(oneLine).join("\t")
      );
    signal.throwIfAborted();
    download(fileName("logs", "log"), "text/plain", `${rows.join("\n")}\n`);
  }, []);

  const { data } = logs;
  const shown = data?.lines ?? [];
  return (
    <>
      <PageHeader
        title="Logs"
        note={data && `${count(data.total, "Line")} ${words}`}
        actions={
          <>
            {!chosen && <LiveButton live={live} onChange={setLive} />}
            <Button disabled={save.isPending} onClick={() => save.mutate(undefined)}>
              <LuDownload aria-hidden />
              Download
            </Button>
            {administrator && (
              <ButtonLink to="/settings/history">
                <LuSettings aria-hidden />
                Log Settings
              </ButtonLink>
            )}
          </>
        }
      />
      <div className="mb-3 flex">
        <FilterBar
          search={{
            label: "Search Logs",
            value: get("search"),
            onChange: (search) => set({ search }),
          }}
        >
          <Filter
            name="Time"
            any={timeName(DEFAULT_TIME)}
            value={chosen ? "chosen" : get("time")}
            options={[
              ...LOG_TIMES.filter(([key]) => key !== DEFAULT_TIME).map(
                ([key, name]): [string, string] => [key, name]
              ),
              ...(chosen ? [["chosen", "Chosen Time"] as [string, string]] : []),
            ]}
            onChange={(next) => next !== "chosen" && set({ time: next, from: "", to: "" })}
          />
          <Filter
            name="Level"
            any={MINIMUMS.info}
            value={get("level")}
            options={(Object.entries(MINIMUMS) as [string, string][]).filter(
              ([key]) => key !== "info"
            )}
            onChange={(level) => set({ level })}
          />
          <Filter
            name="Source"
            any={administrator ? "All Devices And Apps" : "All Devices"}
            value={get("source")}
            options={[
              ...devices
                .filter(hasLogs)
                .map(({ id, name }): [string, string] => [`device:${id}`, name]),
              ...apps
                .filter(({ details }) => details && (details.logs || details.containers.length > 0))
                .map(({ key, name }): [string, string] => [`app:${key}`, name]),
            ]}
            onChange={(next) => set({ source: next })}
          />
        </FilterBar>
      </div>
      <Loaded of={logs}>
        {data && data.volume.length > 0 && (
          <div className="mb-3">
            <Volume
              volume={data.volume}
              step={data.step}
              from={data.from}
              to={data.to}
              onPick={(start, end) =>
                set({
                  from: new Date(start).toISOString(),
                  to: new Date(end).toISOString(),
                  time: "",
                })
              }
            />
          </div>
        )}
        <section className="card overflow-hidden">
          <Loaded of={logs} empty={data && shown.length === 0 && LOGS_EMPTY[data.status]}>
            <LogTable lines={shown} devices={devices} apps={apps} />
            {data && data.total > shown.length && limit < LOG_LIMIT && (
              <div className="border-t border-divider p-3 text-center">
                <Button
                  small
                  disabled={logs.isFetching}
                  onClick={() => setLimit(Math.min(LOG_LIMIT, limit + STEP * 2))}
                >
                  Show More
                </Button>
              </div>
            )}
          </Loaded>
        </section>
      </Loaded>
    </>
  );
};

export default LogsPage;
