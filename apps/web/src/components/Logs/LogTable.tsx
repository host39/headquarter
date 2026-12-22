import type { AppDto, DeviceDto, LogLevel, LogLineDto } from "@headquarter/contracts";
import { AppIcon } from "@web/components/App/AppIcon";
import { Button, ButtonLink } from "@web/components/Button/Button";
import { DeviceIcon } from "@web/components/Device/DeviceIcon";
import { Pill, type Tone } from "@web/components/Pill";
import { copy } from "@web/lib/copy";
import { keyed, LEVELS, linesAround } from "@web/lib/logs";
import { toSeconds, when } from "@web/lib/time";
import { devicePath } from "@web/routes/path";
import { type FC, useState } from "react";

const TONES: Record<LogLevel, Tone> = {
  error: "down",
  warning: "degraded",
  info: "neutral",
  debug: "neutral",
};

type LogTableProps = {
  lines: LogLineDto[];
  devices: DeviceDto[];
  apps: AppDto[];
  /** On a device's own page: without the Source column and the link back to it. */
  single?: boolean;
};

/** The app a container's line belongs to, for administrators, who see where apps run. */
function appOf(line: LogLineDto, apps: AppDto[]): AppDto | undefined {
  return apps.find(({ details }) => {
    if (!details) return false;
    const { logs, containers } = details;
    if (
      logs?.deviceId === line.deviceId &&
      logs.source === line.source &&
      logs.name === line.name
    ) {
      return true;
    }
    return containers.some(
      ({ deviceId, container }) =>
        deviceId === line.deviceId &&
        container?.engine === line.source &&
        container.name === line.name
    );
  });
}

export const LogTable: FC<LogTableProps> = ({ lines, devices, apps, single = false }) => {
  const [opened, setOpened] = useState<string>();
  const columns = single
    ? "md:grid-cols-[5.5rem_5rem_13rem_minmax(0,1fr)]"
    : "md:grid-cols-[5.5rem_5rem_10rem_15rem_minmax(0,1fr)]";
  return (
    <div>
      <div
        aria-hidden
        className={`hidden h-9 items-center gap-x-3 border-b border-line px-4 text-xs font-medium text-muted md:grid ${columns}`}
      >
        <span>Time</span>
        <span>Level</span>
        {!single && <span>Source</span>}
        <span>Origin</span>
        <span>Message</span>
      </div>
      <ol>
        {keyed(lines).map(({ key, line }) => {
          const device = devices.find(({ id }) => id === line.deviceId);
          const app = single ? undefined : appOf(line, apps);
          const open = opened === key;
          return (
            <li key={key} className="border-b border-divider last:border-b-0">
              <button
                type="button"
                data-row
                aria-expanded={open}
                onClick={() => setOpened(open ? undefined : key)}
                className={`flex min-h-9 w-full flex-wrap items-center gap-x-3 gap-y-0.5 px-4 py-1.5 text-left font-mono text-[13px] hover:bg-raised md:grid ${columns}`}
              >
                <time dateTime={line.time} title={when(line.time)} className="text-muted">
                  {toSeconds(line.time)}
                </time>
                <span className="font-sans">
                  <Pill tone={TONES[line.level]}>{LEVELS[line.level]}</Pill>
                </span>
                {!single && (
                  <span className="flex min-w-0 items-center gap-2 font-sans">
                    {app ? (
                      <AppIcon app={app} className="size-5" />
                    ) : (
                      device && <DeviceIcon device={device} small />
                    )}
                    <span className="truncate">{app?.name ?? device?.name}</span>
                  </span>
                )}
                <span className="truncate text-muted max-md:hidden">
                  {app && `${device?.name} · `}
                  {line.source} · {line.name}
                </span>
                <span className="truncate max-md:w-full">{line.message}</span>
              </button>
              {open && <LogDetails line={line} device={device} single={single} />}
            </li>
          );
        })}
      </ol>
    </div>
  );
};

type LogDetailsProps = { line: LogLineDto; device: DeviceDto | undefined; single: boolean };

const LogDetails: FC<LogDetailsProps> = ({ line, device, single }) => {
  const facts: [string, string | undefined | null][] = [
    ["Time", when(line.time).replace(/\d\d:\d\d$/, toSeconds(line.time))],
    ["Device", device?.name],
    ["Source", line.source],
    ["Origin", line.name],
    ["Path", line.path],
    ...Object.entries(line.extra),
  ];
  return (
    <div className="bg-accent-tint/50 px-4 py-3">
      <p className="font-mono text-[13px] break-words whitespace-pre-wrap">{line.message}</p>
      <dl className="my-2.5 flex flex-wrap gap-x-5 gap-y-1 text-[13px]">
        {facts.map(
          ([name, value]) =>
            value && (
              <div key={name} className="flex gap-1.5">
                <dt className="text-muted">{name}</dt>
                <dd className="break-all">{value}</dd>
              </div>
            )
        )}
      </dl>
      <div className="flex flex-wrap gap-2">
        <ButtonLink small to={linesAround(line)}>
          Show Lines Around This
        </ButtonLink>
        <Button small onClick={() => copy(line.message)}>
          Copy Line
        </Button>
        {!single && device && (
          <ButtonLink small to={devicePath(device.id, "logs")}>
            Open Device Logs
          </ButtonLink>
        )}
      </div>
    </div>
  );
};
