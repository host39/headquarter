import { PageTitle } from "@web/components/Layout/PageTitle";
import type { Device, Metric } from "@web/model";
import { usePortal, usePreference } from "@web/portal";
import { Panel, Pill, Segments, Toggle } from "@web/ui";
import { Link } from "react-router-dom";

function percentage(value: Metric) {
  return typeof value === "number" ? `${value}%` : value;
}
function fields(device: Device) {
  const values: Record<string, string> = {
    "Online And Last Seen": device.status,
    Addresses: device.network.map((item) => item.address).join(" · ") || "Unavailable",
    "DNS Servers": device.dns,
  };
  const mobile = device.kind.startsWith("Android");
  if (mobile) values.Battery = percentage(device.battery);
  else values.CPU = percentage(device.cpu);
  values.Memory = percentage(device.memory);
  values.Storage = percentage(device.disk);
  if (mobile) values["Lock Status"] = device.health["Lock Status"] ?? "Unavailable";
  values["host39 App Versions"] =
    Object.entries(device.versions)
      .map(([app, value]) => `${app} ${value}`)
      .join(", ") || "Unavailable";
  if (mobile) {
    values.Location = "Opted Out · Permission Not Requested";
    values["Call Logs"] = "Never Collected";
  }
  return Object.entries(values).map(([name, value]) => ({
    name,
    value,
    shared: name !== "Location" && name !== "Call Logs",
    history: ["Online And Last Seen", "Battery", "Storage"].includes(name)
      ? "Keep 30 Days"
      : "Latest Only",
  }));
}

function SharedFields({ device, phone = false }: { device: Device; phone?: boolean }) {
  const { person } = usePortal();
  const [preferences, update] = usePreference<Record<string, { shared: boolean; history: string }>>(
    `sharing-${device.id}`,
    {}
  );
  const rows = fields(device).map((row) => ({ ...row, ...preferences[row.name] }));
  const owner = person === device.owner;
  return (
    <Panel
      title={phone ? "What This Phone Shares" : "Shared Fields"}
      actions={
        !phone && (
          <span className="muted">
            {rows.filter((row) => row.shared).length} of {rows.length} Shared
          </span>
        )
      }
    >
      {!phone && (
        <div className="sharing-grid sharing-labels">
          <span>Field</span>
          <span>Shared</span>
          <span>History</span>
          <span>Latest Value</span>
        </div>
      )}
      {rows
        .filter((row) => !phone || !["Memory", "host39 App Versions"].includes(row.name))
        .map(({ name, value, shared, history }) => {
          const excluded = name === "Call Logs" || name === "Location";
          return (
            <div key={name} className={phone ? "between phone-field" : "sharing-grid"}>
              <span>
                {name}
                {phone && excluded && <small>{value}</small>}
              </span>
              <Toggle
                label={name}
                checked={shared}
                disabled={!owner || excluded}
                onChange={(shared) => update({ ...preferences, [name]: { shared, history } })}
              />
              {!phone && (
                <>
                  {name === "Call Logs" ? (
                    <span className="muted">Never Kept</span>
                  ) : (
                    <select
                      className="small"
                      aria-label={`${name} history`}
                      value={history}
                      disabled={!owner || !shared}
                      onChange={(event) =>
                        update({ ...preferences, [name]: { shared, history: event.target.value } })
                      }
                    >
                      {["Latest Only", "Keep 7 Days", "Keep 30 Days", "Keep 90 Days"].map(
                        (label) => (
                          <option key={label}>{label}</option>
                        )
                      )}
                    </select>
                  )}
                  <span>{shared || excluded ? value : "Opted Out"}</span>
                </>
              )}
            </div>
          );
        })}
    </Panel>
  );
}

function Reporting({ device, phone = false }: { device: Device; phone?: boolean }) {
  const { notify, person } = usePortal();
  const [interval, setInterval] = usePreference(`period-${device.id}`, "60 Min");
  const [connection, setConnection] = usePreference(`network-${device.id}`, "Local Or VPN");
  const [hub, setHub] = usePreference(`hub-${device.id}`, "hq.lab.home");
  const selector = (
    <Segments
      values={
        phone && interval !== "6 Hours" ? ["15 Min", "60 Min"] : ["15 Min", "60 Min", "6 Hours"]
      }
      value={interval}
      onChange={setInterval}
    />
  );
  if (phone)
    return (
      <section className="panel padded">
        <div className="between">
          <span>
            <strong>{hub}</strong>
            <small>Last report {device.seen}</small>
          </span>
          <Pill value={device.status === "Online" ? "Connected" : device.status} />
        </div>
        <div className="between cadence">
          {selector}
          <button
            type="button"
            className="btn"
            onClick={() => notify("Sample data · No phone agent connected")}
          >
            Report Now
          </button>
        </div>
      </section>
    );
  return (
    <section className="panel padded">
      <h2>Reporting</h2>
      <fieldset className="reporting" disabled={device.owner !== person}>
        <div className="field">Report Every{selector}</div>
        <label className="field">
          Hub Address
          <input value={hub} onChange={(event) => setHub(event.target.value)} />
        </label>
        <div className="field">
          Connect Over
          <Segments
            values={["Local Or VPN", "VPN Only"]}
            value={connection}
            onChange={setConnection}
          />
        </div>
      </fieldset>
    </section>
  );
}

export function Permissions({ device }: { device: Device }) {
  const { person, notify, record } = usePortal();
  const [policy, setPolicy] = usePreference<Record<string, boolean>>(`policy-${device.id}`, {
    "Update Agent": false,
    "Update host39 Apps": false,
    "Change DNS Servers": false,
    "Ask Me Before Each Change": true,
  });
  return (
    <div className="split permissions">
      <SharedFields device={device} />
      <div className="stack">
        <section className="panel padded">
          <h2>Changes Headquarter Can Make</h2>
          {Object.entries(policy).map(([name, checked]) => {
            const unsupported = device.kind.startsWith("Android") && name === "Change DNS Servers";
            return (
              <div className="between item" key={name}>
                <span>
                  {name}
                  {unsupported && <small>Not supported on Android.</small>}
                </span>
                <Toggle
                  label={name}
                  checked={checked}
                  disabled={unsupported || device.owner !== person}
                  onChange={(value) => {
                    setPolicy({ ...policy, [name]: value });
                    record({
                      device: device.name,
                      action: `${name} · ${value ? "On" : "Off"}`,
                      outcome: "Queued",
                      reason: "Waiting for the device",
                    });
                    notify("Queued · Waiting for the device");
                  }}
                />
              </div>
            );
          })}
        </section>
        <Reporting device={device} />
      </div>
    </div>
  );
}

export function Phone() {
  const { devices, person } = usePortal();
  const phone = devices.find(
    (device) => device.kind === "Android Phone" && device.owner === person
  );
  return (
    <>
      <PageTitle page="This Phone" />
      <div className="phone-page stack">
        <div>
          <h1>This Phone</h1>
          <span className="muted">{phone ? `${phone.name} · Read Only` : "Unavailable"}</span>
        </div>
        {phone && (
          <>
            <Reporting device={phone} phone />
            <SharedFields device={phone} phone />
            <Link className="link" to={`/devices/${phone.id}/permissions`}>
              All Permissions
            </Link>
          </>
        )}
      </div>
    </>
  );
}
