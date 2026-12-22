import type { DeviceDto, LogLevel, SharingDto, TelemetryDto } from "@headquarter/contracts";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { describe } from "@web/api/client";
import { addLogPath, removeLogPath } from "@web/api/devices";
import { fetchDeviceLogStorage, fetchLogs } from "@web/api/logs";
import { isAdministrator, useUser } from "@web/auth/session";
import { AppIcon } from "@web/components/App/AppIcon";
import { Button, ButtonLink } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Field, Segmented, Select, Setting, Switch } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { LiveButton } from "@web/components/Logs/LiveButton";
import { LogTable } from "@web/components/Logs/LogTable";
import { Loaded } from "@web/components/Suspense/Loaded";
import { useApps } from "@web/hooks/data";
import { useChange } from "@web/hooks/useChange";
import { useSaveSharing, useSharing } from "@web/hooks/useSharing";
import { asRows, field, fieldName } from "@web/lib/fields";
import { LOGS_EMPTY, MINIMUMS } from "@web/lib/logs";
import { count, size } from "@web/lib/text";
import path from "@web/routes/path";
import { type FC, useState } from "react";
import { LuPlus, LuTrash2 } from "react-icons/lu";

const LIVE_MS = 3000;
const DAY_MS = 86_400_000;
const SHOWN = 50;

const FILTERS = { debug: "All", warning: "Warnings", error: "Errors" };

type LogsTabProps = { device: DeviceDto; report: TelemetryDto | undefined };

export const LogsTab: FC<LogsTabProps> = ({ device, report }) => {
  const [minimum, setMinimum] = useState<keyof typeof FILTERS>("debug");
  const [live, setLive] = useState(false);
  const logs = useQuery({
    queryKey: ["logs", "device", device.id, minimum],
    queryFn: () =>
      fetchLogs({
        device: device.id,
        minimum,
        limit: SHOWN,
        from: new Date(Date.now() - DAY_MS).toISOString(),
      }),
    refetchInterval: live && LIVE_MS,
    placeholderData: keepPreviousData,
  });
  const { data } = logs;
  return (
    <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_21.25rem]">
      <Card
        title="Recent Logs"
        actions={
          <>
            <Segmented label="Level" value={minimum} options={FILTERS} onChange={setMinimum} />
            <LiveButton small live={live} onChange={setLive} />
            <ButtonLink small to={`${path.logs}?source=device:${device.id}`}>
              Open In Logs
            </ButtonLink>
          </>
        }
      >
        <Loaded of={logs} empty={data?.lines.length === 0 && LOGS_EMPTY[data.status]}>
          <LogTable single lines={data?.lines ?? []} devices={[device]} apps={[]} />
        </Loaded>
      </Card>
      <LogSources device={device} report={report} />
    </div>
  );
};

type SourceProps = {
  name: string;
  note: string;
  shared: boolean;
  log: { minimum: LogLevel; keepDays: number } | null;
  /** Why it cannot be turned on. */
  blocked: string | false;
  editable: boolean;
  onChange: (change: { shared?: boolean; minimum?: LogLevel; keepDays?: number }) => void;
  onRemove?: () => void;
};

const KEEP = [1, 3, 7, 14, 30, 60, 90];

const Source: FC<SourceProps> = ({
  name,
  note,
  shared,
  log,
  blocked,
  editable,
  onChange,
  onRemove,
}) => {
  const days = log && !KEEP.includes(log.keepDays) ? [...KEEP, log.keepDays] : KEEP;
  return (
    <div className="border-b border-divider py-3 last:border-b-0">
      <div className="flex items-center gap-3">
        <div className="min-w-0 flex-1">
          <p className="font-medium">{name}</p>
          <p className="font-mono text-xs break-all text-muted">{blocked || note}</p>
        </div>
        {onRemove && (
          <button
            type="button"
            aria-label={`Remove ${note}`}
            onClick={onRemove}
            className="icon-button"
          >
            <LuTrash2 aria-hidden />
          </button>
        )}
        <Switch
          label={`${name} ${onRemove ? note : ""}`}
          checked={shared}
          disabled={!editable || (Boolean(blocked) && !shared)}
          onChange={(next) => onChange({ shared: next })}
        />
      </div>
      {shared && log && (
        <div className="mt-2 grid grid-cols-2 gap-2">
          <Select
            quiet
            label={`How Long ${name} Is Kept`}
            value={String(log.keepDays)}
            options={days.map((day) => [String(day), `Keep ${count(day, "Day")}`])}
            disabled={!editable}
            onChange={(next) => onChange({ keepDays: Number(next) })}
          />
          <Select
            quiet
            label={`Lowest Level Of ${name}`}
            value={log.minimum}
            options={Object.entries(MINIMUMS) as [LogLevel, string][]}
            disabled={!editable}
            onChange={(minimum) => onChange({ minimum })}
          />
        </div>
      )}
    </div>
  );
};

function sourceNote(id: string, report: TelemetryDto | undefined): string {
  if (id === "logs.journal") return "journalctl · all units";
  if (id === "logs.logread") return "logread";
  const engine = id === "logs.docker" ? "docker" : "podman";
  const containers = asRows(field(report, "containers.list")?.value).filter(
    (row) => row.engine === engine
  );
  return containers.length > 0 ? count(containers.length, "container") : "all containers";
}

function blockedBy(source: SharingDto["fields"][number]): string | false {
  if (!source.available) return "Not installed";
  return !source.allowedOnDevice && "Off on the device";
}

const LogSources: FC<LogsTabProps> = ({ device, report }) => {
  const administrator = isAdministrator(useUser());
  const sharing = useSharing(device.id);
  const save = useSaveSharing(device.id);
  const [adding, setAdding] = useState(false);
  const remove = useChange(
    (pattern: string) => removeLogPath(device.id, pattern),
    ["devices", "activity"]
  );
  const storage = useQuery({
    queryKey: ["log-storage", device.id],
    queryFn: () => fetchDeviceLogStorage(device.id),
  }).data;
  const apps = useApps().data ?? [];
  const overrides = apps.filter(
    ({ details }) => details?.logs?.deviceId === device.id && details.logs.keepDays !== null
  );
  const { data } = sharing;
  const editable = data?.editable ?? false;
  const sources = data?.fields.filter(
    ({ category, supported }) => category === "logs" && supported
  );
  return (
    <Card
      title="Log Sources"
      padded
      actions={
        storage?.usedMb != null && (
          <span className="text-[13px] text-muted">{size(storage.usedMb)} Stored</span>
        )
      }
    >
      <Loaded of={sharing}>
        {data && !data.logsEnabled && (
          <p className="py-2 text-[13px] text-muted">This hub does not store logs.</p>
        )}
        {data && !editable && (
          <p className="py-2 text-[13px] text-muted">Only the owner can change what is shared.</p>
        )}
        {sources?.map((source) => (
          <Source
            key={source.id}
            name={fieldName(source.id)}
            note={sourceNote(source.id, report)}
            shared={source.shared}
            log={source.log}
            blocked={blockedBy(source)}
            editable={editable}
            onChange={(change) => save.mutate({ fields: { [source.id]: change } })}
          />
        ))}
        {data?.logPaths.map((file) => (
          <Source
            key={file.pattern}
            name="Log File"
            note={file.pattern}
            shared={file.shared}
            log={file.log}
            blocked={!file.allowedOnDevice && `${file.pattern} is off on the device`}
            editable={editable}
            onChange={(change) => save.mutate({ logPaths: { [file.pattern]: change } })}
            onRemove={administrator || editable ? () => remove.mutate(file.pattern) : undefined}
          />
        ))}
        {administrator && device.state === "active" && (
          <Button small className="my-3" onClick={() => setAdding(true)}>
            <LuPlus aria-hidden />
            Add Log File
          </Button>
        )}
        {overrides.length > 0 && (
          <div className="border-t border-divider pt-3 pb-1">
            <h3 className="mb-1 text-[13px] font-medium text-muted">App Overrides</h3>
            {overrides.map((app) => (
              <Setting key={app.key} name={app.name} note={app.details?.logs?.name}>
                <AppIcon app={app} className="order-first size-5" />
                <span className="text-[13px] text-muted">
                  Keep {count(app.details?.logs?.keepDays ?? 0, "Day")}
                </span>
              </Setting>
            ))}
          </div>
        )}
      </Loaded>
      {adding && <AddLogFile device={device} onClose={() => setAdding(false)} />}
    </Card>
  );
};

const AddLogFile: FC<{ device: DeviceDto; onClose: () => void }> = ({ device, onClose }) => {
  const [pattern, setPattern] = useState("");
  const add = useChange(() => addLogPath(device.id, pattern.trim()), ["devices", "activity"], {
    quiet: true,
  });
  return (
    <Dialog
      title="Add Log File"
      onClose={onClose}
      onSubmit={() => add.mutate(undefined, { onSuccess: onClose })}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={add.isPending}>
            Add Log File
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <Field
          label="Path"
          placeholder="/var/log/nginx/*.log"
          value={pattern}
          required
          autoCapitalize="none"
          spellCheck={false}
          onChange={(event) => setPattern(event.currentTarget.value)}
        />
        <p className="text-[13px] text-muted">
          The device must allow the path in its own configuration, and its owner shares it.
        </p>
        <Problem text={add.error && describe(add.error)} />
      </div>
    </Dialog>
  );
};
