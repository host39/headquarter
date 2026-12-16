import { PageTitle } from "@web/components/Layout/PageTitle";

import type { Device } from "@web/model";
import { usePortal } from "@web/portal";
import { canCopy, command, useDeviceKeys } from "@web/routes/devices/keys";
import { Containers, Facts, History, Overview } from "@web/routes/devices/overview";
import { Hosts } from "@web/routes/devices/router";
import { Review } from "@web/routes/home/page";
import { Logs } from "@web/routes/logs/page";
import { Activity, Permissions } from "@web/routes/settings/page";
import { DeviceIcon, Modal, Pill } from "@web/ui";
import { ChevronLeft, Ellipsis, SquareTerminal } from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";

function tabs(device: Device) {
  if (device.kind === "OpenWrt Router")
    return [
      "Overview",
      "Host Entries",
      "DNS",
      "Static Routes",
      "DHCP Leases",
      "WireGuard Peers",
      "Firewall",
      "Activity",
    ];
  const pages = ["Overview", "History"];
  if (device.containers.length) pages.push("Containers");
  if (!device.kind.startsWith("Android")) pages.push("Logs");
  return [...pages, "Permissions", "Activity"];
}
function Content({ device, title }: { device: Device; title: string }) {
  switch (title) {
    case "Overview":
      return <Overview device={device} />;
    case "History":
      return <History device={device} all />;
    case "Containers":
      return <Containers device={device} />;
    case "Logs":
      return <Logs device={device} />;
    case "Activity":
      return <Activity device={device} />;
    case "Permissions":
      return <Permissions device={device} />;
    case "Host Entries":
      return <Hosts device={device} />;
    case "DNS":
      return <Facts title="DNS" values={{ "DNS Servers": device.dns }} />;
    default:
      return <Facts title={title} values={device.router[title] ?? { Status: "Unavailable" }} />;
  }
}
function slug(label: string) {
  return label.toLowerCase().replaceAll(" ", "-");
}
function DeviceDetail({ device, tab }: { device: Device; tab: string }) {
  const { copy, devices } = usePortal();

  const [more, setMore] = useState(false);
  const sections = tabs(device);
  const title = sections.find((label) => slug(label) === tab);
  const root = `/devices/${device.id}`;
  useDeviceKeys(devices, device);
  return (
    <>
      <PageTitle page={device.name} />
      <Link className="row back-link" to="/devices">
        <ChevronLeft size={14} />
        Devices
      </Link>
      <div className="between detail-head">
        <div className="row identity">
          <DeviceIcon device={device} size={22} />
          <div>
            <div className="row identity-label">
              <h1>{device.name}</h1>
              <Pill value={device.status} />
              {device.id === "c02" && (
                <span className="desktop-only">
                  <Pill value="Hub Host" />
                </span>
              )}
              <span className="desktop-only">
                <Pill value={device.writable ? "Changes Allowed" : "Read Only"} />
              </span>
            </div>
            <div className="muted">
              {device.kind} · {device.system}
              <span className="desktop-only">
                {" "}
                · Owner {device.owner} · Agent {device.version}
              </span>
            </div>
          </div>
        </div>
        <div className="row detail-actions">
          {device.status === "Pending Approval" && <Review device={device} />}
          {canCopy(device) && (
            <button type="button" className="btn" onClick={() => copy(command(device))}>
              <SquareTerminal size={15} />
              Copy SSH Command
            </button>
          )}
          <button
            type="button"
            className="btn"
            aria-label="Device information"
            onClick={() => setMore(true)}
          >
            <Ellipsis size={16} />
          </button>
        </div>
      </div>
      <nav aria-label="Device tabs" className="tabs">
        {sections.map((label) => (
          <Link
            aria-current={label === title ? "page" : undefined}
            key={label}
            to={label === "Overview" ? root : `${root}/${slug(label)}`}
          >
            {label}
          </Link>
        ))}
      </nav>
      {title ? <Content device={device} title={title} /> : <div className="empty">Unavailable</div>}
      {more && (
        <Modal title={device.name} onClose={() => setMore(false)}>
          <div className="dialog-body">
            <Facts
              title="Device Information"
              values={{
                Owner: device.owner,
                Agent: device.version,
                "Last Seen": device.seen,
                "Remote Shell": "Disabled",
                Access: device.writable ? "Changes Allowed" : "Read Only",
              }}
            />
          </div>
        </Modal>
      )}
    </>
  );
}
export function DevicePage() {
  const { id, tab = "overview" } = useParams();
  const { devices } = usePortal();
  const device = devices.find((row) => row.id === id);
  if (!device)
    return (
      <div className="panel empty">
        <PageTitle page="Device Unavailable" />
        <h1>Device Unavailable</h1>
        <Link className="link" to="/devices">
          Back to Devices
        </Link>
      </div>
    );
  return <DeviceDetail key={device.id} device={device} tab={tab} />;
}
