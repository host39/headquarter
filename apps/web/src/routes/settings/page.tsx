import { previewAudience, switchView } from "@web/api/demo";
import { fetchHealth } from "@web/api/routes/health";
import { accents, useAppearance } from "@web/components/Layout/Base";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { API_URL } from "@web/config";
import type { Device, PublicApp } from "@web/model";
import { csv, usePortal, usePreference } from "@web/portal";
import { AppIcon } from "@web/routes/apps/icons";
import { defaults, expiry } from "@web/routes/devices/enroll";
import { Filter, Header, Pill, Segments, Toggle } from "@web/ui";
import { Funnel } from "lucide-react";
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import "@web/routes/settings/settings.css";

export { Permissions, Phone } from "@web/routes/settings/permissions";

const sections = new Map([
  ["general", "General"],
  ["roles", "Users And Roles"],
  ["devices", "Devices And Enrollment"],
  ["history", "History And Retention"],
  ["updates", "Agent Updates"],
  ["account", "Account"],
]);

function Appearance() {
  const [settings, update] = useAppearance();
  const { notify } = usePortal();
  return (
    <section className="panel padded">
      <h2>Appearance</h2>
      <div className="between item">
        Theme
        <Segments
          values={["Light", "Dark", "System"]}
          value={settings.theme}
          onChange={(theme) => update({ ...settings, theme })}
        />
      </div>
      <div className="between item accent-choice">
        <span>
          Accent Colour
          <small>
            {settings.accent}
            {settings.accent === accents[0] ? " (Default)" : ""}
          </small>
        </span>
        <div>
          <div className="row swatches">
            {accents.map((accent) => (
              <button
                key={accent}
                type="button"
                aria-label={accent}
                title={accent}
                data-accent={accent}
                aria-pressed={settings.accent === accent}
                onClick={() => update({ ...settings, accent })}
              />
            ))}
          </div>
          <button
            className="btn primary"
            type="button"
            onClick={() => notify(`${settings.accent} · ${settings.density}`)}
          >
            Preview Button
          </button>
        </div>
      </div>
      <div className="between item">
        Density
        <Segments
          values={["Comfortable", "Compact"]}
          value={settings.density}
          onChange={(density) => update({ ...settings, density })}
        />
      </div>
    </section>
  );
}

function Enrollment() {
  const [config, setConfig] = usePreference("enrollment", defaults);
  return (
    <section className="panel padded">
      <h2>Enrollment</h2>
      <label className="between item">
        Default Token Expiry
        <select
          value={config.expiry}
          onChange={(event) => setConfig({ ...config, expiry: event.target.value })}
        >
          {expiry.map((value) => (
            <option key={value}>{value}</option>
          ))}
        </select>
      </label>
      <div className="between item">
        <span>
          Require Approval<small>New devices wait for an administrator.</small>
        </span>
        <Toggle
          label="Require Approval"
          checked={config.approval}
          onChange={(approval) => setConfig({ ...config, approval })}
        />
      </div>
      <div className="between item">
        New Devices Start Read Only
        <Toggle
          label="New Devices Start Read Only"
          checked={config.readOnly}
          onChange={(readOnly) => setConfig({ ...config, readOnly })}
        />
      </div>
      <div className="between item">
        <span>
          Enrolling Gives Portal Access<small>People sign in with their own account.</small>
        </span>
        <Toggle
          label="Enrolling Gives Portal Access"
          checked={false}
          disabled
          onChange={() => {}}
        />
      </div>
    </section>
  );
}

function Retention() {
  const days = ["Keep 7 Days", "Keep 14 Days", "Keep 30 Days", "Keep 90 Days", "Keep 1 Year"];
  const [policy, update] = usePreference<Record<string, string>>("retention", {
    "Default History": days[2],
    "Activity Log": days[4],
    "Default Log Retention": days[1],
    "Mark Device Stale After": "2 Missed Reports",
  });
  return (
    <section className="panel padded">
      <h2>History And Retention</h2>
      {Object.entries(policy).map(([key, value]) => (
        <label className="between item" key={key}>
          {key}
          <select
            value={value}
            onChange={(event) => update({ ...policy, [key]: event.target.value })}
          >
            {(key === "Mark Device Stale After"
              ? ["2 Missed Reports", "3 Missed Reports", "5 Missed Reports"]
              : days
            ).map((option) => (
              <option key={option}>{option}</option>
            ))}
          </select>
        </label>
      ))}
      <div className="between item">
        Storage Used<span className="muted">1.8 GB of history, 6.4 GB of logs</span>
      </div>
    </section>
  );
}

function Connections() {
  const [health, setHealth] = useState("Unavailable");
  async function check() {
    setHealth("Checking…");
    try {
      setHealth((await fetchHealth()).status);
    } catch {
      setHealth("Unavailable");
    }
  }
  return (
    <section className="panel padded">
      <h2>Device Connections</h2>
      <div className="between item">
        <span>
          Listen On<small>Where agents can reach the hub.</small>
        </span>
        Private Ranges Only
      </div>
      <div className="between item">
        Allowed Networks
        <span className="networks">
          {["10.0.0.0/8", "192.168.0.0/16", "100.64.0.0/10"].map((network) => (
            <code key={network}>{network}</code>
          ))}
        </span>
      </div>
      <div className="between item">
        Hub Address<span>hq.lab.home</span>
      </div>
      <div className="between item">
        <span>
          Remote Shell<small>Off. Headquarter shows SSH commands to copy instead.</small>
        </span>
        <Toggle label="Remote Shell" checked={false} disabled onChange={() => {}} />
      </div>
      {import.meta.env.PUBLIC_API_URL && (
        <div className="between item">
          <span>
            API Health
            <small>
              {API_URL} · {health}
            </small>
          </span>
          <button type="button" className="btn small" onClick={check}>
            Check Health
          </button>
        </div>
      )}
    </section>
  );
}

function Audiences() {
  const { apps } = usePortal();
  const [audience, select] = useState("Administrator");
  const [records, setRecords] = useState<PublicApp[] | null>(apps);
  const [loading, setLoading] = useState(false);
  async function show(value: string) {
    select(value);
    setLoading(true);
    try {
      setRecords(
        value === "Administrator"
          ? apps
          : await previewAudience(value === "Manager" ? "manager" : "user")
      );
    } catch {
      setRecords(null);
    } finally {
      setLoading(false);
    }
  }
  return (
    <>
      <label className="between item">
        Preview App Access
        <select disabled={loading} value={audience} onChange={(event) => show(event.target.value)}>
          <option>Administrator</option>
          <option>Manager</option>
          <option>User</option>
        </select>
      </label>
      {loading ? (
        <p>Loading…</p>
      ) : records ? (
        <div className="role-apps">
          {records.map((app) => (
            <span className="row" key={app.id}>
              <AppIcon app={app} size={23} />
              {app.name}
            </span>
          ))}
        </div>
      ) : (
        <p>Unavailable</p>
      )}
      <a className="link" href="/public" target="_blank" rel="noopener">
        Preview Signed-Out Page
      </a>
    </>
  );
}

export function Settings() {
  const [params] = useSearchParams();
  const section = params.get("section") ?? "general";
  const { person, devices } = usePortal();
  const general = section === "general" || !sections.has(section);
  const accounts = section === "roles" || section === "account";
  return (
    <>
      <PageTitle page="Settings" />
      <Header title="Settings" meta="Headquarter on hq.lab.home" />
      <div className="settings-page">
        <nav aria-label="Settings">
          {[...sections].map(([key, title]) => (
            <Link
              key={key}
              to={`/settings?section=${key}`}
              aria-current={section === key ? "page" : undefined}
            >
              {title}
            </Link>
          ))}
        </nav>
        <div className="settings-panels">
          {general && <Appearance />}
          {(general || section === "devices") && (
            <>
              <Connections />
              <Enrollment />
            </>
          )}
          {(general || section === "history") && <Retention />}
          {accounts && (
            <section className="panel padded">
              <h2>{sections.get(section)}</h2>
              <div className="between item">
                {person}
                <Pill value="Administrator" />
              </div>
              {section === "roles" ? (
                <Audiences />
              ) : (
                <button className="btn" type="button" onClick={() => switchView("end")}>
                  Sign Out
                </button>
              )}
            </section>
          )}
          {section === "updates" && (
            <section className="panel padded">
              <h2>Agent Versions</h2>
              {devices.map((device) => (
                <Link className="between item" key={device.id} to={`/devices/${device.id}`}>
                  {device.name}
                  <code>{device.version}</code>
                </Link>
              ))}
            </section>
          )}
        </div>
      </div>
    </>
  );
}

const columns = ["When", "Person", "Action", "Device", "Outcome", "Reason"];
export function Activity({ device }: { device?: Device }) {
  const { activity } = usePortal();
  const [outcome, setOutcome] = useState("Any");
  const [person, setPerson] = useState("Anyone");
  const [when, setWhen] = useState("Last 7 Days");
  const [text, setText] = useState("");
  const rows = activity.filter((row) => {
    if (device && row.device !== device.name) return false;
    if (when === "Today" && row.time !== "Now" && !row.time.startsWith("Today")) return false;
    if (outcome !== "Any" && row.outcome !== outcome) return false;
    if (person !== "Anyone" && row.person !== person) return false;
    return Object.values(row).join(" ").toLowerCase().includes(text.trim().toLowerCase());
  });
  function exportRows() {
    csv("activity.csv", [
      columns,
      ...rows.map((row) => [row.time, row.person, row.action, row.device, row.outcome, row.reason]),
    ]);
  }
  return (
    <>
      {!device && (
        <>
          <PageTitle page="Activity" />
          <Header title="Activity" meta="Every change, approval and sign-in, newest first">
            <button type="button" className="btn" onClick={exportRows}>
              Export CSV
            </button>
          </Header>
        </>
      )}
      <div className="row filters audit-filters">
        <Funnel size={14} />
        <Filter label="When" value={when} options={["Last 7 Days", "Today"]} onChange={setWhen} />
        <Filter
          label="Outcome"
          value={outcome}
          options={["Any", ...new Set(activity.map((row) => row.outcome))]}
          onChange={setOutcome}
        />
        <Filter
          label="Person"
          value={person}
          options={["Anyone", ...new Set(activity.map((row) => row.person))]}
          onChange={setPerson}
        />
        <input
          aria-label="Filter activity"
          placeholder="Add Filter"
          value={text}
          onChange={(event) => setText(event.target.value)}
        />
      </div>
      <div className="panel audit">
        <table className="list-table">
          <thead>
            <tr>
              {columns.map((key) => (
                <th key={key}>{key}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={[row.time, row.person, row.action, row.device].join("/")}>
                <td className="muted">{row.time}</td>
                <td>{row.person}</td>
                <td>{row.action}</td>
                <td>{row.device}</td>
                <td>
                  <Pill value={row.outcome} />
                </td>
                <td className="muted">{row.reason}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!rows.length && <div className="empty muted">No activity matches.</div>}
      </div>
    </>
  );
}

export function Archived() {
  const { archived, restore } = usePortal();
  return (
    <>
      <PageTitle page="Archived" />
      <Header title="Archived" meta="Devices" />
      <div className="panel padded">
        {archived.map((device) => (
          <div className="between item" key={device.id}>
            {device.name}
            <button className="btn small" type="button" onClick={() => restore(device)}>
              Restore
            </button>
          </div>
        ))}
        {!archived.length && (
          <div className="empty muted">
            No archived devices.
            <Link className="link" to="/devices">
              {" "}
              View Devices
            </Link>
          </div>
        )}
      </div>
    </>
  );
}
