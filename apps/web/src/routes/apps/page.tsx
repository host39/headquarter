import { PageTitle } from "@web/components/Layout/PageTitle";
import { type Access, type App, levels, type PublicApp } from "@web/model";
import { usePortal } from "@web/portal";
import { AppEditor } from "@web/routes/apps/editor";
import { AppIcon } from "@web/routes/apps/icons";
import { Header, Pill } from "@web/ui";
import {
  Check,
  ChevronDown,
  ChevronLeft,
  Ellipsis,
  Eye,
  Globe,
  Plus,
  Settings,
  ShieldCheck,
  Star,
  TriangleAlert,
  User,
  Users,
  X,
} from "lucide-react";
import { Link, useSearchParams } from "react-router-dom";
import "@web/routes/apps/apps.css";

export { AppIcon };

function Tile({ app }: { app: PublicApp }) {
  const status = app.status;
  const StatusIcon = status === "Down" ? X : status === "Degraded" ? TriangleAlert : Check;
  return (
    <a
      className="app-tile"
      href={app.address}
      target={app.newTab ? "_blank" : "_self"}
      rel="noopener noreferrer"
      title={app.address}
    >
      {status && status !== "Up" && (
        <span className="app-warning">
          <Pill value={status} />
        </span>
      )}
      <span className="app-mark">
        <AppIcon app={app} size={64} />
        {status && (
          <span className="app-state" data-status={status} title={status}>
            <StatusIcon size={10} strokeWidth={3} />
            <span className="sr-only">{status}</span>
          </span>
        )}
      </span>
      <strong>{app.name}</strong>
      <span className="app-address">
        {app.address.replace(/^https?:\/\//i, "").replace(/\/$/, "")}
      </span>
    </a>
  );
}

export function PublicApps({ apps }: { apps: PublicApp[] }) {
  if (!apps.length) return null;
  return (
    <main className="public-apps">
      <div className="muted">lab.home</div>
      <h1>Apps</h1>
      <div className="app-grid">
        {apps.map((app) => (
          <Tile key={app.id} app={app} />
        ))}
      </div>
    </main>
  );
}

export function Apps() {
  const { apps, saveApp, canManage } = usePortal();
  const sorted = [...apps].sort((left, right) => Number(right.pinned) - Number(left.pinned));
  return (
    <>
      <PageTitle page="Apps" />
      <Header
        title="Apps"
        meta={`${apps.length} ${apps.length === 1 ? "App" : "Apps"} Available To You`}
      >
        {canManage && (
          <Link className="btn manage-link" to="/apps/manage" aria-label="Manage Apps">
            <Settings size={16} />
            <span>Manage Apps</span>
          </Link>
        )}
      </Header>
      <div className="app-grid">
        {sorted.map((app) => (
          <div key={app.id} className="app-item">
            <Tile app={app} />
            <button
              type="button"
              className="pin-app"
              aria-label={`${app.pinned ? "Unpin" : "Pin"} ${app.name}`}
              aria-pressed={app.pinned}
              onClick={() => saveApp({ ...app, pinned: !app.pinned })}
            >
              <Star size={15} fill={app.pinned ? "currentColor" : "none"} />
            </button>
          </div>
        ))}
      </div>
      {!apps.length && <p className="muted">No apps available.</p>}
    </>
  );
}

const symbols = {
  Public: Globe,
  "Signed-In Users": User,
  Managers: Users,
  Administrators: ShieldCheck,
};

function AccessPill({ value }: { value: Access }) {
  const Icon = symbols[value];
  return (
    <span className="access-pill" data-access={value}>
      <Icon size={12} />
      {value}
    </span>
  );
}

function AppRow({ app, edit }: { app: App; edit: () => void }) {
  const { saveApp } = usePortal();
  return (
    <tr>
      <td>
        <button className="row app-name" type="button" onClick={edit}>
          <AppIcon app={app} size={28} />
          {app.name}
        </button>
      </td>
      <td>
        <code>{app.address}</code>
      </td>
      <td>
        <div className="row access-select">
          <AccessPill value={app.access} />
          <ChevronDown size={13} />
          <select
            aria-label={`Access for ${app.name}`}
            value={app.access}
            onChange={(event) => saveApp({ ...app, access: event.target.value as Access })}
          >
            {levels.map((level) => (
              <option key={level}>{level}</option>
            ))}
          </select>
        </div>
      </td>
      <td className="muted" data-label="Health Check">
        {app.health ? <code>{app.health}</code> : "Off"}
      </td>
      <td>{app.status ? <Pill value={app.status} /> : app.health ? "Unavailable" : "Off"}</td>
      <td data-label="Logs Kept">
        {app.logs
          ? app.logs.days
            ? `${app.logs.days} ${app.logs.days === 1 ? "Day" : "Days"}`
            : "Device Default"
          : "Off"}
      </td>
      <td>
        <button type="button" className="edit-app" aria-label={`Edit ${app.name}`} onClick={edit}>
          <Ellipsis size={17} />
        </button>
      </td>
    </tr>
  );
}

export function ManageApps() {
  const { apps, canManage } = usePortal();
  const [params, setParams] = useSearchParams();
  const editing = params.get("edit");
  const active = apps.find((app) => app.id === editing);
  if (!canManage) return <Header title="Not Allowed" />;
  return (
    <>
      <PageTitle page="Manage Apps" />
      <Header
        title="Manage Apps"
        meta={
          <Link to="/apps" className="row link">
            <ChevronLeft size={13} /> Apps
          </Link>
        }
      >
        <a
          className="btn preview-public"
          href="/public"
          target="_blank"
          rel="noopener"
          aria-label="Preview Signed-Out Page"
        >
          <Eye size={15} />
          <span>Preview Signed-Out Page</span>
        </a>
        <button type="button" className="btn primary" onClick={() => setParams({ edit: "new" })}>
          <Plus size={15} /> Add App
        </button>
      </Header>
      <div className="access-summary">
        {levels.map((level) => (
          <span className="row" key={level}>
            <AccessPill value={level} />
            {apps.filter((app) => app.access === level).length}
          </span>
        ))}
      </div>
      <div className="panel manage-list">
        <table aria-label="Manage Apps">
          <thead>
            <tr>
              {["App", "Address", "Who Can See It", "Health Check", "Status", "Logs Kept", ""].map(
                (label) => (
                  <th key={label}>{label}</th>
                )
              )}
            </tr>
          </thead>
          <tbody>
            {apps.map((app) => (
              <AppRow key={app.id} app={app} edit={() => setParams({ edit: app.id })} />
            ))}
          </tbody>
        </table>
        {!apps.length && <p>No apps yet.</p>}
      </div>
      {(editing === "new" || active) && (
        <AppEditor key={editing} app={active} close={() => setParams({}, { replace: true })} />
      )}
    </>
  );
}
