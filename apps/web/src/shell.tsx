import { switchView } from "@web/api/demo";
import { inactive } from "@web/keyboard";
import { usePortal } from "@web/portal";
import { AppIcon } from "@web/routes/apps/icons";
import { Enroll } from "@web/routes/devices/enroll";
import { DeviceIcon, Modal } from "@web/ui";
import {
  Activity,
  AlignLeft,
  Archive,
  Check,
  CircleHelp,
  Ellipsis,
  House,
  LayoutGrid,
  Monitor,
  Plus,
  Search,
  Settings,
  Smartphone,
} from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { Link, NavLink, useLocation, useNavigate } from "react-router-dom";

const links = [
  { to: "/", title: "Home", icon: House, key: "h" },
  { to: "/devices", title: "Devices", icon: Monitor, key: "d" },
  { to: "/apps", title: "Apps", icon: LayoutGrid, key: "a" },
  { to: "/activity", title: "Activity", icon: Activity, key: "l" },
  { to: "/logs", title: "Logs", icon: AlignLeft, key: "o" },
  { to: "/settings", title: "Settings", icon: Settings, key: "s" },
  { to: "/phone", title: "This Phone", icon: Smartphone, key: "p" },
];
export function Brand() {
  return (
    <span className="brand">
      <img alt="Headquarter" src="/headquarter-lockup.svg" />
      <img alt="Headquarter" src="/headquarter-lockup-white.svg" />
    </span>
  );
}
function Navigation({ mobile = false }) {
  return (
    <nav
      className={mobile ? "bottom-nav" : "side-nav"}
      aria-label={mobile ? "Mobile navigation" : "Navigation"}
    >
      {(mobile ? [...links.slice(0, 3), links[6], links[5]] : links.slice(0, 5)).map(
        ({ to, title, icon: Icon }) => (
          <NavLink to={to} key={to}>
            <span>
              <Icon size={mobile ? 19 : 16} />
            </span>
            {title}
          </NavLink>
        )
      )}
    </nav>
  );
}
const keys: Record<string, string[][]> = {
  General: [
    ["Keyboard Shortcuts", "Shift ?"],
    ["Close Dialog", "Esc"],
    ["Search", "Ctrl/⌘ K"],
  ],
  "Go To": links.map(({ title, key }) => [title, `G ${key.toUpperCase()}`]),
  Devices: [
    ["Enroll Device", "E"],
    ["Add Filter", "F"],
    ["Next or Previous Device", "J K"],
    ["Open Device", "Enter"],
    ["Copy SSH Command", "C"],
  ],
  Changes: [
    ["Approve Selected", "A"],
    ["Reject Selected", "R"],
    ["New Host Entry", "N"],
  ],
};
export function Shortcuts({
  onClose,
  signedOut = false,
}: {
  onClose: () => void;
  signedOut?: boolean;
}) {
  return (
    <Modal title="Keyboard Shortcuts" onClose={onClose} width={720}>
      <div className="dialog-body shortcuts">
        {Object.entries(keys)
          .filter(([title]) => !signedOut || title === "General")
          .map(([title, list]) => (
            <section key={title}>
              <h3>{title}</h3>
              {list
                .filter(([action]) => !signedOut || action !== "Search")
                .map(([action, combo]) => (
                  <div className="between item" key={action}>
                    {action}
                    <span className="row">
                      {combo.split(" ").map((key) => (
                        <kbd key={key}>{key}</kbd>
                      ))}
                    </span>
                  </div>
                ))}
            </section>
          ))}
      </div>
      <footer className="dialog-footer">
        <button type="button" className="btn" onClick={onClose}>
          Close
        </button>
      </footer>
    </Modal>
  );
}

function SearchDialog({ onClose }: { onClose: () => void }) {
  const { apps, devices, review } = usePortal();
  const [query, setQuery] = useState("");
  const [index, setIndex] = useState(0);
  const navigate = useNavigate();
  const results = [
    ...devices.map((device) => ({
      id: device.id,
      group: "Devices",
      name: device.name,
      icon: <DeviceIcon device={device} />,
      detail: `${device.kind} · ${device.network[0]?.address ?? device.status}`,
      open: () => navigate(`/devices/${device.id}`),
    })),
    ...apps.map((app) => ({
      id: app.id,
      group: "Apps",
      name: app.name,
      icon: <AppIcon app={app} size={28} />,
      detail: app.address,
      open: () => window.open(app.address, app.newTab ? "_blank" : "_self", "noopener,noreferrer"),
    })),
    ...devices
      .filter((device) => device.status === "Pending Approval")
      .map((device) => ({
        id: device.id,
        group: "Actions",
        name: `Approve ${device.name}`,
        icon: <Check size={18} />,
        detail: "",
        open: () => review(device, true),
      })),
    ...links.map(({ title, to, icon: Icon }) => ({
      id: to,
      group: "Actions",
      name: `Go to ${title}`,
      icon: <Icon size={18} />,
      detail: "",
      open: () => navigate(to),
    })),
  ].filter((result) =>
    `${result.name} ${result.detail}`.toLowerCase().includes(query.trim().toLowerCase())
  );
  const list = useRef<HTMLDivElement>(null);
  function choose(position: number) {
    if (!results[position]) return;
    results[position].open();
    onClose();
  }
  return (
    <Modal title="Search" width={640} onClose={onClose}>
      <label className="row search-field">
        <Search size={18} />
        <input
          aria-label="Search Headquarter"
          placeholder="Search devices, apps and actions"
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            setIndex(0);
          }}
          onKeyDown={(event) => {
            if (event.key === "Enter") choose(index);
            if (results.length && ["ArrowDown", "ArrowUp"].includes(event.key)) {
              event.preventDefault();
              const next =
                (index + (event.key === "ArrowDown" ? 1 : -1) + results.length) % results.length;
              setIndex(next);
              list.current?.querySelectorAll("button")[next]?.scrollIntoView({ block: "nearest" });
            }
          }}
        />
        <kbd>Esc</kbd>
      </label>
      <div className="results" ref={list}>
        {results.map(({ id, name, icon, group, detail }, position) => (
          <div key={group + id}>
            {results[position - 1]?.group !== group && <h4>{group}</h4>}
            <button
              type="button"
              className={`row result ${index === position ? "current" : ""}`}
              onClick={() => choose(position)}
            >
              {icon}
              <span>
                {name}
                <small>{detail}</small>
              </span>
            </button>
          </div>
        ))}
        {!results.length && <p className="empty muted">No matching results</p>}
      </div>
    </Modal>
  );
}

type Dialog = "help" | "search" | "enroll" | "menu" | null;
export function Shell({ children }: { children: ReactNode }) {
  const [dialog, setDialog] = useState<Dialog>(null);
  const { pathname } = useLocation();
  const { person } = usePortal();
  const navigate = useNavigate();
  const menu = useRef<HTMLDivElement>(null);
  const prefix = useRef(0);
  const close = () => setDialog(null);
  useEffect(() => {
    function outside(event: PointerEvent) {
      if (
        event.target instanceof Element &&
        !event.target.closest("[data-account]") &&
        !menu.current?.contains(event.target)
      )
        setDialog((value) => (value === "menu" ? null : value));
    }
    function go(event: KeyboardEvent, key: string) {
      prefix.current = 0;
      const match = links.find((item) => item.key === key);
      if (!match) return;
      event.preventDefault();
      navigate(match.to);
      setDialog(null);
    }
    function activate(key: string) {
      if (key === "g") prefix.current = Date.now();
      if (key === "f" && pathname !== "/devices") navigate("/devices?filter=1");
      const action: Record<string, Dialog> = { escape: null, "?": "help", e: "enroll" };
      if (Object.hasOwn(action, key)) setDialog(action[key]);
    }
    function shortcut(event: KeyboardEvent) {
      const key = event.key.toLowerCase();
      if ((event.ctrlKey || event.metaKey) && key === "k") {
        event.preventDefault();
        setDialog("search");
        return;
      }
      if (inactive(event)) return;
      if (Date.now() - prefix.current < 1200) go(event, key);
      else activate(key);
    }
    document.addEventListener("pointerdown", outside);
    document.addEventListener("keydown", shortcut);
    return () => {
      document.removeEventListener("pointerdown", outside);
      document.removeEventListener("keydown", shortcut);
    };
  }, [navigate, pathname]);
  useEffect(() => {
    if (pathname) window.scrollTo(0, 0);
  }, [pathname]);
  const account = (
    <button
      type="button"
      data-account=""
      className="icon-btn account-trigger"
      aria-label="Account menu"
      aria-expanded={dialog === "menu"}
      onClick={() => setDialog(dialog === "menu" ? null : "menu")}
    >
      <Ellipsis className="desktop-only" size={16} />
      <span className="avatar mobile-only">JD</span>
    </button>
  );
  return (
    <>
      <aside className="sidebar">
        <Link to="/">
          <Brand />
        </Link>
        <button type="button" className="btn search-btn" onClick={() => setDialog("search")}>
          <Search size={15} />
          Search<kbd>Ctrl K</kbd>
        </button>
        <Navigation />
        <div className="sidebar-footer">
          <div className="sample">Sample data</div>
          <div className="row account">
            <span className="avatar">JD</span>
            <span>
              {person}
              <small>Administrator</small>
            </span>
            {account}
          </div>
        </div>
      </aside>
      <div className="mobile-top mobile-only">
        <Link to="/">
          <Brand />
        </Link>
        <span className="sample">Sample data</span>
        <button
          type="button"
          aria-label="Search"
          className="btn"
          onClick={() => setDialog("search")}
        >
          <Search size={17} />
        </button>
        {pathname === "/devices" ? (
          <button
            type="button"
            aria-label="Enroll Device"
            className="btn primary"
            onClick={() => setDialog("enroll")}
          >
            <Plus size={19} />
          </button>
        ) : (
          account
        )}
      </div>
      <main className="workspace">{children}</main>
      <Navigation mobile />
      {dialog === "menu" && (
        <div className="panel account-menu" ref={menu}>
          <Link to="/settings" onClick={close}>
            <Settings size={16} />
            Settings
          </Link>
          <button type="button" onClick={() => setDialog("help")}>
            <CircleHelp size={16} />
            Help
          </button>
          <Link to="/archived" onClick={close}>
            <Archive size={16} />
            Archived
          </Link>
          <button type="button" className="danger" onClick={() => switchView("end")}>
            Sign Out
          </button>
        </div>
      )}
      {dialog === "search" && <SearchDialog onClose={close} />}
      {dialog === "help" && <Shortcuts onClose={close} />}
      {dialog === "enroll" && <Enroll close={close} />}
    </>
  );
}
