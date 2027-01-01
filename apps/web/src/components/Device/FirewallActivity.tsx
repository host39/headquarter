import {
  FIREWALL_ACTIVITY_SEARCH_BYTES,
  type FirewallActivityEvent,
  type FirewallActivityKind,
} from "@web/api/firewallActivity";
import { Button } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { useFirewallActivity } from "@web/hooks/useFirewallActivity";
import { useEffect, useState } from "react";

type Filter = { kind?: FirewallActivityKind; search?: string };

const LABELS = { allowed: "Allowed", blocked: "Blocked", change: "Firewall changes" };
const CHANGE_LABELS = {
  network: "Network changed",
  vpn_up: "VPN connected",
  vpn_down: "VPN disconnected",
  rules: "Rules changed",
  firewall_on: "Firewall turned on",
  firewall_off: "Firewall turned off",
};
const FAILURES = {
  cursor_reset: "This traffic view expired or access changed. Refresh to open a new view.",
  denied: "You don’t have access to firewall activity.",
  offline:
    "Device offline. Firewall rules and network activity are stored on this device. Reconnect it to view traffic or manage rules.",
  unsupported_agent: "This device Agent does not support live firewall activity.",
  unsupported: "The firewall service does not provide retained activity.",
  stopped: "The firewall service is stopped on this device.",
  incompatible: "This firewall service version is incompatible with Headquarter.",
  oversized: "This traffic response is too large to display.",
  unavailable: "The device did not return firewall activity. Try refreshing in a moment.",
};
const FORM_CONTROL =
  "min-h-11 w-full rounded-lg border border-line bg-surface px-3 text-sm text-fg md:min-h-9";

function TrafficRow({ row }: { row: FirewallActivityEvent }) {
  const last = new Date(row.last * 1_000);
  return (
    <li className="grid gap-x-4 gap-y-1 px-4 py-3 text-sm md:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_auto]">
      {row.kind === "change" ? (
        <p className="font-medium">{CHANGE_LABELS[row.change]}</p>
      ) : (
        <>
          <p className="min-w-0 break-all font-medium">{row.target.id}</p>
          <p className="text-muted">
            {LABELS[row.kind]} · {row.target.kind === "container" ? "Container" : "Application"}
          </p>
        </>
      )}
      <p className="text-muted md:col-start-3">
        <time dateTime={last.toISOString()}>{last.toLocaleString()}</time>
        {row.count > 1 && <span> · {row.count} events</span>}
      </p>
    </li>
  );
}

function TrafficResults({ id, filter }: { id: string; filter: Filter }) {
  const { view, busy, failure, request } = useFirewallActivity(id, filter);
  const rows =
    view && [...view.rows.values()].sort((a, b) => b.last - a.last || a.id.localeCompare(b.id));
  const message = failure
    ? FAILURES[failure]
    : busy === "start"
      ? "Reading retained activity…"
      : rows?.length === 0
        ? "No matching activity."
        : undefined;
  return (
    <div>
      {message && (
        <p className="px-4 py-3 text-sm text-muted" role="status">
          {message}
        </p>
      )}
      {view?.recovered && (
        <p className="px-4 py-3 text-sm text-muted" role="status">
          Storage recovery may have removed some older activity.
        </p>
      )}
      {!!rows?.length && (
        <ul className="divide-y divide-line border-t border-line">
          {rows.map((row) => (
            <TrafficRow key={row.id} row={row} />
          ))}
        </ul>
      )}
      {view?.hasOlder && view.canReadChanges && (
        <p className="px-4 pt-3 text-sm text-muted">
          Load the remaining older pages to start live updates.
        </p>
      )}
      <div className="flex flex-wrap gap-2 px-4 py-3">
        <Button small disabled={!!busy} onClick={() => request("refresh")}>
          Refresh Activity
        </Button>
        {view?.hasOlder && (
          <Button small disabled={!!busy} onClick={() => request("older")}>
            {busy === "older_page" ? "Loading Older Activity…" : "Load Older Activity"}
          </Button>
        )}
      </div>
    </div>
  );
}

function Filters({ id }: { id: string }) {
  const [filter, setFilter] = useState<Filter>({});
  const [error, setError] = useState(false);
  return (
    <>
      <form
        className="flex flex-col gap-3 px-4 py-3 md:flex-row md:items-end"
        onSubmit={(event) => {
          event.preventDefault();
          const fields = new FormData(event.currentTarget);
          const search = String(fields.get("search") ?? "").trim();
          const kind = fields.get("kind") as FirewallActivityKind | "";
          if (new TextEncoder().encode(search).length > FIREWALL_ACTIVITY_SEARCH_BYTES) {
            setError(true);
            return;
          }
          setError(false);
          setFilter({ search: search || undefined, kind: kind || undefined });
        }}
      >
        <label className="flex min-w-0 flex-1 flex-col gap-1 text-sm font-medium">
          Search Activity
          <input
            name="search"
            type="search"
            className={FORM_CONTROL}
            autoComplete="off"
            maxLength={FIREWALL_ACTIVITY_SEARCH_BYTES}
            aria-invalid={error}
            aria-describedby={error ? "firewall-search-error" : undefined}
          />
        </label>
        <label className="flex flex-col gap-1 text-sm font-medium">
          Event Type
          <select name="kind" className={FORM_CONTROL}>
            <option value="">All events</option>
            <option value="allowed">{LABELS.allowed}</option>
            <option value="blocked">{LABELS.blocked}</option>
            <option value="change">{LABELS.change}</option>
          </select>
        </label>
        <Button type="submit">Apply Filters</Button>
      </form>
      {error && (
        <p id="firewall-search-error" className="px-4 text-sm text-down" role="alert">
          Shorten the search to continue.
        </p>
      )}
      <TrafficResults key={JSON.stringify(filter)} id={id} filter={filter} />
    </>
  );
}

function useTrafficVisibility() {
  const [visible, setVisible] = useState(() => document.visibilityState === "visible");
  useEffect(() => {
    const sync = () => setVisible(document.visibilityState === "visible");
    const hide = () => setVisible(false);
    document.addEventListener("visibilitychange", sync);
    window.addEventListener("pagehide", hide);
    window.addEventListener("pageshow", sync);
    return () => {
      document.removeEventListener("visibilitychange", sync);
      window.removeEventListener("pagehide", hide);
      window.removeEventListener("pageshow", sync);
    };
  }, []);
  return visible;
}

export function FirewallActivity({ id }: { id: string }) {
  const [open, setOpen] = useState(false);
  const visible = useTrafficVisibility();
  return (
    <Card
      title="Firewall Activity"
      actions={
        <Button
          small
          aria-expanded={open && visible}
          aria-controls="firewall-activity"
          onClick={() => setOpen(!open)}
        >
          {open ? "Hide Activity" : "View Activity"}
        </Button>
      }
    >
      <div id="firewall-activity" hidden={!open || !visible}>
        {open && visible && <Filters id={id} />}
      </div>
    </Card>
  );
}
