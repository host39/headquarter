import type { CommandDto, DeviceDto, TelemetryDto } from "@headquarter/contracts";
import { isAdministrator, useUser } from "@web/auth/session";
import { OutcomePill } from "@web/components/Activity/OutcomePill";
import { Button } from "@web/components/Button/Button";
import { useSendChange } from "@web/components/Device/ChangeDialog";
import { Confirm } from "@web/components/Dialog/Confirm";
import { Pill } from "@web/components/Pill";
import { type ChangeKind, useOpen } from "@web/components/Shell/ShellContext";
import { type Column, DataTable } from "@web/components/Table/DataTable";
import { useCommands } from "@web/hooks/data";
import { changeText, reasonText } from "@web/lib/activity";
import { asList, asRows, field, missing, type Row } from "@web/lib/fields";
import { type Managed, managedEntries } from "@web/lib/router";
import { useShortcut } from "@web/lib/shortcuts";
import { ago, when } from "@web/lib/time";
import { type FC, type ReactNode, useState } from "react";
import { LuPlus, LuTrash2 } from "react-icons/lu";

type TabProps = { device: DeviceDto; report: TelemetryDto | undefined };

/** The router's part of the page: a header line, then the table. */
const Section: FC<{ note: ReactNode; action?: ReactNode; children: ReactNode }> = ({
  note,
  action,
  children,
}) => (
  <>
    <div className="mb-3 flex min-h-9 flex-wrap items-center justify-between gap-3">
      <span className="text-[13px] text-muted">{note}</span>
      {action}
    </div>
    <section className="card overflow-hidden">{children}</section>
  </>
);

const Empty: FC<{ children: ReactNode }> = ({ children }) => (
  <p className="px-4 py-10 text-center text-muted">{children}</p>
);

/** Opens the dialog for a new change of the tab; `N` does too. */
const NewChange: FC<{ device: DeviceDto; kind: ChangeKind; children: string }> = ({
  device,
  kind,
  children,
}) => {
  const administrator = isAdministrator(useUser()) && device.state === "active";
  const open = useOpen();
  const start = () => open({ what: "change", kind, deviceId: device.id });
  useShortcut("n", administrator && start);
  if (!administrator) return null;
  return (
    <Button variant="primary" onClick={start} className="max-md:w-full">
      {kind !== "dns.servers" && <LuPlus aria-hidden />}
      {children}
    </Button>
  );
};

type EntriesProps = TabProps & {
  fieldId: string;
  kind: "hosts.entries" | "routes.static";
  /** The reported field that names an entry. */
  name: "name" | "target";
  add: string;
  one: string;
  columns: [label: string, key: string][];
};

/** Settings that Headquarter can add and remove, next to those made on the router. */
const Entries: FC<EntriesProps> = ({ device, report, fieldId, kind, name, add, one, columns }) => {
  const administrator = isAdministrator(useUser()) && device.state === "active";
  const commands = useCommands(device.id).data ?? [];
  const send = useSendChange();
  const [removing, setRemoving] = useState<Managed>();
  const entry = field(report, fieldId);
  const rows = managedEntries(asRows(entry?.value), commands, kind, name);
  const source = ({ change }: Managed) => (change ? "Headquarter" : "On Device");
  const result = ({ change }: Managed) =>
    change ? <OutcomePill outcome={change.state} /> : <Pill>Not Managed</Pill>;
  const remove = (managed: Managed) =>
    administrator &&
    managed.present && (
      <button
        type="button"
        aria-label={`Remove ${managed.key}`}
        onClick={() => setRemoving(managed)}
        className="icon-button border border-line"
      >
        <LuTrash2 aria-hidden />
      </button>
    );
  return (
    <Section
      note={entry?.status === "shared" ? `${rows.length} ${add}` : missing(entry)}
      action={
        <NewChange device={device} kind={kind}>
          {`Add ${one}`}
        </NewChange>
      }
    >
      {rows.length === 0 ? (
        <Empty>No {add}</Empty>
      ) : (
        <DataTable
          rows={rows}
          rowKey={({ key, present }) => `${key} ${present}`}
          columns={[
            ...columns.map(
              ([label, key]): Column<Managed> => ({ label, cell: ({ row }) => row[key] })
            ),
            { label: "Source", className: "text-muted", cell: source },
            { label: "Result", cell: result },
            {
              label: "Reason",
              className: "text-muted",
              cell: ({ change }) => reasonText(change?.reason),
            },
            {
              label: "Changed",
              className: "whitespace-nowrap text-muted",
              cell: ({ change }) => change && when(change.finishedAt ?? change.createdAt),
            },
            { label: "", className: "text-right", cell: remove },
          ]}
          card={(managed) => (
            <div className="flex items-center gap-3">
              <div className="min-w-0 flex-1">
                <p className="font-medium break-words">{managed.key}</p>
                <p className="text-[13px] text-muted">
                  {managed.row[columns[1]?.[1] ?? ""]}
                  {managed.change?.reason && ` · ${reasonText(managed.change.reason)}`}
                </p>
              </div>
              {result(managed)}
              {remove(managed)}
            </div>
          )}
        />
      )}
      {removing && (
        <Confirm
          title={`Remove ${one}`}
          action="Remove"
          onClose={() => setRemoving(undefined)}
          onConfirm={() =>
            send.mutateAsync({
              deviceIds: [device.id],
              capability: kind,
              arguments: { op: "remove", [name]: removing.key },
            })
          }
        >
          {removing.key} is removed from {device.name}.
        </Confirm>
      )}
    </Section>
  );
};

export const HostEntries: FC<TabProps> = (props) => (
  <Entries
    {...props}
    fieldId="router.hosts"
    kind="hosts.entries"
    name="name"
    add="Host Entries"
    one="Host Entry"
    columns={[
      ["Hostname", "name"],
      ["Address", "address"],
    ]}
  />
);

export const StaticRoutes: FC<TabProps> = (props) => (
  <Entries
    {...props}
    fieldId="router.routes"
    kind="routes.static"
    name="target"
    add="Static Routes"
    one="Static Route"
    columns={[
      ["Target", "target"],
      ["Gateway", "gateway"],
      ["Interface", "interface"],
    ]}
  />
);

export const Dns: FC<TabProps> = ({ device, report }) => {
  const entry = field(report, "net.dns");
  const servers = asList(entry?.value);
  const changes = (useCommands(device.id).data ?? []).filter(
    ({ capability }) => capability === "dns.servers"
  );
  return (
    <>
      <Section
        note={entry?.status === "shared" ? "DNS Servers" : missing(entry)}
        action={
          <NewChange device={device} kind="dns.servers">
            Change DNS Servers
          </NewChange>
        }
      >
        {servers.length === 0 ? (
          <Empty>No DNS Servers</Empty>
        ) : (
          <ol className="px-4">
            {servers.map((server) => (
              <li key={server} className="list-row">
                {server}
              </li>
            ))}
          </ol>
        )}
      </Section>
      {changes.length > 0 && <Changes changes={changes} />}
    </>
  );
};

const Changes: FC<{ changes: CommandDto[] }> = ({ changes }) => (
  <section className="card mt-5 overflow-hidden">
    <DataTable
      rows={changes}
      rowKey={({ id }) => id}
      columns={[
        {
          label: "Change",
          cell: ({ capability, arguments: input }) => changeText(capability, input),
        },
        { label: "Result", cell: ({ state }) => <OutcomePill outcome={state} /> },
        { label: "Reason", className: "text-muted", cell: ({ reason }) => reasonText(reason) },
        {
          label: "Changed",
          className: "whitespace-nowrap text-muted",
          cell: ({ finishedAt, createdAt }) => when(finishedAt ?? createdAt),
        },
      ]}
      card={({ capability, arguments: input, state, reason }) => (
        <div className="flex items-center gap-3">
          <div className="min-w-0 flex-1">
            <p className="font-medium break-words">{changeText(capability, input)}</p>
            <p className="text-[13px] text-muted">{reasonText(reason)}</p>
          </div>
          <OutcomePill outcome={state} />
        </div>
      )}
    />
  </section>
);

type ReportedProps = {
  report: TelemetryDto | undefined;
  fieldId: string;
  nothing: string;
  columns: [label: string, key: string][];
};

/** What the device reports as rows, to read only. */
export const Reported: FC<ReportedProps> = ({ report, fieldId, nothing, columns }) => {
  const entry = field(report, fieldId);
  const rows = asRows(entry?.value);
  const text = (row: Row, key: string) => {
    const value = row[key];
    if (key === "handshake" && value) return ago(Number(value) * 1000);
    return value || "None";
  };
  return (
    <section className="card overflow-hidden">
      {rows.length === 0 ? (
        <Empty>{entry?.status === "shared" ? nothing : missing(entry)}</Empty>
      ) : (
        <DataTable
          rows={rows}
          rowKey={(row) => JSON.stringify(row)}
          columns={columns.map(
            ([label, key]): Column<Row> => ({
              label,
              className: "break-all",
              cell: (row) => text(row, key),
            })
          )}
          card={(row) => (
            <>
              <p className="font-medium break-all">{text(row, columns[0]?.[1] ?? "")}</p>
              <p className="text-[13px] break-all text-muted">
                {columns
                  .slice(1)
                  .map(([label, key]) => `${label} ${text(row, key)}`)
                  .join(" · ")}
              </p>
            </>
          )}
        />
      )}
    </section>
  );
};
