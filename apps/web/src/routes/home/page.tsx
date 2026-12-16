import { PageTitle } from "@web/components/Layout/PageTitle";
import type { Device } from "@web/model";
import { usePortal, usePreference } from "@web/portal";
import { AppIcon } from "@web/routes/apps/icons";
import { EnrollButton } from "@web/routes/devices/enroll";
import { DeviceIcon, Header, MetricBar, Modal, Panel, Pill } from "@web/ui";
import { ArrowDown, ArrowUp, Ellipsis } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import "@web/routes/home/home.css";

export function Review({ device }: { device: Device }) {
  const { review } = usePortal();
  return (
    <div className="row review">
      <button type="button" className="btn small" onClick={() => review(device, false)}>
        Reject
      </button>
      <button type="button" className="btn primary small" onClick={() => review(device, true)}>
        Approve
      </button>
    </div>
  );
}
function issues(devices: Device[]) {
  return devices
    .slice()
    .reverse()
    .flatMap((device) =>
      device.notice && device.status !== "Awaiting Report" ? [{ device, ...device.notice }] : []
    );
}
function Sparkline({ device, range }: { device: Device; range: string }) {
  const points = device.history.CPU.slice(
    range === "Last Hour" ? -12 : range === "Last 24 Hours" ? -36 : -120
  );
  if (!points.length) return <span className="muted">{device.cpu}</span>;
  return (
    <svg width="120" height="24" viewBox="0 0 120 24" aria-label={`CPU ${device.cpu}%`}>
      <title>CPU {device.cpu}%</title>
      <polyline
        fill="none"
        stroke="var(--hq-accent)"
        strokeWidth="1.4"
        points={points
          .map((cpu, i) => `${(i * 120) / (points.length - 1)},${22 - cpu * 0.28}`)
          .join(" ")}
      />
    </svg>
  );
}
const cards = ["Needs Attention", "Devices At A Glance", "Pinned Apps", "Recent Changes"];
export default function Home() {
  const { apps, devices, activity, person } = usePortal();
  const [custom, setCustom] = useState(false);
  const [order, setOrder] = usePreference("cards", cards);
  const [range, setRange] = useState("Last 24 Hours");
  const [period, setPeriod] = useState("This Week");
  const attention = issues(devices);
  const pending = devices.filter((row) => row.status === "Pending Approval").length;
  const changes = activity.filter((item) =>
    ["Applied", "Failed", "Refused", "Queued"].includes(item.outcome)
  );
  const recent = changes.filter(
    (item) => period === "This Week" || item.time.startsWith("Today") || item.time === "Now"
  );
  const pinned = apps.filter((item) => item.pinned);
  const now = new Date();
  const online = devices.filter((device) => device.status === "Online").length;
  const updates = devices.filter((device) => device.version !== "0.3.1");
  const summary = ["Applied", "Failed", "Refused", "Queued"]
    .map(
      (status) =>
        `${changes.filter((item) => item.outcome === status).length} ${status.toLowerCase()}`
    )
    .join(", ");
  const stale = devices.filter((item) => item.status === "Stale").length;
  const offline = devices.filter((item) => item.status === "Offline").length;
  const menu = (
    <button
      type="button"
      className="btn small desktop-only"
      aria-label="Customize sections"
      onClick={() => setCustom(true)}
    >
      <Ellipsis size={15} />
    </button>
  );
  const summaries = [
    [
      "Devices Online",
      `${online} of ${devices.length}`,
      `${stale} stale, ${offline} offline`,
      "/devices",
    ],
    ["Needs Attention", attention.length, `${pending} waiting for approval`, "/devices"],
    ["Changes This Week", changes.length, summary, "/activity"],
    [
      "Agent Updates",
      updates.length,
      updates.map((item) => item.name).join(", "),
      "/settings?section=updates",
    ],
  ] as const;
  function move(index: number, delta: number) {
    const next = [...order];
    next.splice(index + delta, 0, ...next.splice(index, 1));
    setOrder(next);
  }
  const sections: Record<string, React.ReactNode> = {
    [cards[0]]: (
      <Panel
        className="attention"
        title={
          <>
            Needs Attention <span className="muted desktop-only">{attention.length}</span>
          </>
        }
        actions={
          <>
            {menu}
            <Link className="link mobile-only" to="/devices">
              View All
            </Link>
          </>
        }
      >
        {attention.map(({ device, status, description }) => {
          const path = `/devices/${device.id}${status === "Failed" ? "/host-entries" : ""}`;
          return (
            <div key={device.id} className="between attention-item">
              <Link to={path} className="row">
                <DeviceIcon device={device} />
                <div>
                  <div className="row">
                    <strong>{device.name}</strong>
                    <span className="desktop-only">
                      <Pill value={status} />
                    </span>
                  </div>
                  <small className="desktop-only">{description}</small>
                  <small className="mobile-only">
                    {status === "Pending Approval"
                      ? `Read only · Enrolled ${device.seen}`
                      : status === "Stale"
                        ? `Last report ${device.seen}`
                        : description.replace("Host entry ", "")}
                  </small>
                </div>
              </Link>
              <span className="desktop-only">
                {status === "Pending Approval" ? (
                  <Review device={device} />
                ) : (
                  <Link to={path} className="btn small">
                    {status === "Failed" ? "Review" : "View"}
                  </Link>
                )}
              </span>
              <Link to={path} className="mobile-only">
                <Pill value={status === "Pending Approval" ? "Pending" : status} />
              </Link>
            </div>
          );
        })}
      </Panel>
    ),
    [cards[1]]: (
      <Panel
        className="desktop-only glance"
        title="Devices At A Glance"
        actions={
          <div className="row">
            <select
              className="small"
              aria-label="Device history range"
              value={range}
              onChange={(event) => setRange(event.target.value)}
            >
              {["Last Hour", "Last 24 Hours", "Last 7 Days"].map((value) => (
                <option key={value}>{value}</option>
              ))}
            </select>
            {menu}
          </div>
        }
      >
        <table className="list-table">
          <thead>
            <tr>
              {["Device", "Status", "Last Seen", "CPU", "Memory"].map((item) => (
                <th key={item}>{item}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {devices.slice(0, 6).map((device) => (
              <tr key={device.id}>
                <td>
                  <Link className="row" to={`/devices/${device.id}`}>
                    <DeviceIcon device={device} size={14} plain />
                    {device.name}
                  </Link>
                </td>
                <td>
                  <Pill value={device.status} />
                </td>
                <td className="muted">{device.seen}</td>
                <td>
                  <Sparkline device={device} range={range} />
                </td>
                <td>
                  <MetricBar value={device.memory} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <Link className="link view-all" to="/devices">
          View All {devices.length} Devices
        </Link>
      </Panel>
    ),
    [cards[2]]: (
      <Panel
        title="Pinned Apps"
        className="desktop-only"
        actions={
          <Link to="/apps" className="btn small">
            All Apps
          </Link>
        }
      >
        <div className="pinned">
          {pinned.map((app) => (
            <a
              key={app.id}
              className="row"
              href={app.address}
              target={app.newTab ? "_blank" : "_self"}
              rel="noopener noreferrer"
            >
              <AppIcon app={app} size={32} />
              <span>
                {app.name}
                {app.status && (
                  <small>
                    <i data-status={app.status} />
                    {app.status}
                  </small>
                )}
              </span>
            </a>
          ))}
        </div>
        {!pinned.length && <p className="empty muted">No pinned apps</p>}
      </Panel>
    ),
    [cards[3]]: (
      <Panel
        title="Recent Changes"
        actions={
          <select
            className="small"
            aria-label="Recent changes period"
            value={period}
            onChange={(event) => setPeriod(event.target.value)}
          >
            <option>Today</option>
            <option>This Week</option>
          </select>
        }
      >
        {recent.slice(0, period === "Today" ? 8 : 4).map((item) => (
          <Link className="recent" to="/activity" key={item.device + item.time + item.action}>
            <div className="between">
              <strong>{item.device}</strong>
              <Pill value={item.outcome} />
            </div>
            {item.action}
            <small className="desktop-only">{item.time}</small>
          </Link>
        ))}
      </Panel>
    ),
  };
  return (
    <>
      <PageTitle />
      <Header
        title={`Good ${now.getHours() < 12 ? "Morning" : now.getHours() < 18 ? "Afternoon" : "Evening"}, ${person.split(" ")[0]}`}
        meta={now.toLocaleDateString("en-US", { weekday: "long", month: "long", day: "numeric" })}
      >
        <div className="row desktop-only">
          <button type="button" className="btn" onClick={() => setCustom(true)}>
            Customize Home
          </button>
          <EnrollButton />
        </div>
      </Header>
      <div className="summary">
        {summaries.map(([label, value, note, path]) => (
          <Link to={path} key={label} className="panel">
            <div className="muted">{label}</div>
            <h2>{value}</h2>
            <small>{note}</small>
          </Link>
        ))}
      </div>
      <div className="home-grid">
        {[0, 2].map((start) => (
          <div className="stack" key={start}>
            {order.slice(start, start + 2).map((key) => (
              <div className="home-section" key={key}>
                {sections[key]}
              </div>
            ))}
          </div>
        ))}
      </div>
      {custom && (
        <Modal title="Customize Home" onClose={() => setCustom(false)}>
          <div className="dialog-body">
            {order.map((name, index) => (
              <div className="between item" key={name}>
                {name}
                <div className="row">
                  {[-1, 1].map((offset) => (
                    <button
                      type="button"
                      key={offset}
                      className="btn small"
                      disabled={!order[index + offset]}
                      onClick={() => move(index, offset)}
                      aria-label={`Move ${name} ${offset === 1 ? "down" : "up"}`}
                    >
                      {offset === 1 ? <ArrowDown size={14} /> : <ArrowUp size={14} />}
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>
          <footer className="dialog-footer">
            <button type="button" className="btn" onClick={() => setOrder(cards)}>
              Reset
            </button>
            <button type="button" className="btn primary" onClick={() => setCustom(false)}>
              Done
            </button>
          </footer>
        </Modal>
      )}
    </>
  );
}
