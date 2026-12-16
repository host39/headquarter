import type { Device } from "@web/model";
import { usePortal } from "@web/portal";
import { Filter, Modal, Pill } from "@web/ui";
import { Funnel, Plus } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { z } from "zod";

function AddHost({ device, close }: { device: Device; close: () => void }) {
  const { queueHost } = usePortal();
  const [hostname, setHostname] = useState("");
  const [address, setAddress] = useState("");
  const [error, setError] = useState("");
  return (
    <Modal title="Add Host Entry" width={520} onClose={close}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (!z.hostname().safeParse(hostname).success) return setError("Enter a valid hostname.");
          if (!z.ipv4().safeParse(address).success) return setError("Enter a valid IPv4 address.");
          if (device.hosts.some((row) => row.hostname === hostname))
            return setError("This host entry already exists.");
          queueHost(device, hostname, address);
          close();
        }}
      >
        <div className="dialog-body stack">
          <div className="pair">
            <label>
              Hostname
              <input
                required
                value={hostname}
                onChange={(event) => setHostname(event.target.value.trim().toLowerCase())}
              />
            </label>
            <label>
              Address
              <input
                required
                value={address}
                onChange={(event) => setAddress(event.target.value.trim())}
              />
            </label>
          </div>
          <label>
            Send To
            <input readOnly value={device.name} />
          </label>
          {error && (
            <div className="danger" role="alert">
              {error}
            </div>
          )}
        </div>
        <footer className="dialog-footer">
          <button type="button" className="btn" onClick={close}>
            Cancel
          </button>
          <button className="btn primary" type="submit">
            Send To {device.name}
          </button>
        </footer>
      </form>
    </Modal>
  );
}
export function Hosts({ device }: { device: Device }) {
  const [source, setSource] = useState("Any");
  const [result, setResult] = useState("Any");
  const [query, setQuery] = useState("");
  const [params, setParams] = useSearchParams();
  const entries = device.hosts.filter(
    (item) =>
      (source === "Any" || source === item.source) &&
      (result === "Any" || result === item.outcome) &&
      `${item.hostname} ${item.address}`.includes(query.trim().toLowerCase())
  );
  return (
    <div className="stack">
      <div className="row host-tools">
        <div className="filters row">
          <Funnel size={14} />
          <Filter
            label="Source"
            options={["Any", ...new Set(device.hosts.map((row) => row.source))]}
            value={source}
            onChange={setSource}
          />
          <Filter
            label="Result"
            options={["Any", ...new Set(device.hosts.map((row) => row.outcome))]}
            value={result}
            onChange={setResult}
          />
          <input
            aria-label="Filter host entries"
            placeholder="Add Filter"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
          />
        </div>
        {device.writable && (
          <button type="button" className="btn primary" onClick={() => setParams({ add: "host" })}>
            <Plus size={15} />
            Add Host Entry
          </button>
        )}
      </div>
      <div className="panel">
        <table className="list-table hosts">
          <thead>
            <tr>
              {["Hostname", "Address", "Source", "Result", "Reason", "Changed"].map((label) => (
                <th key={label}>{label}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {entries.map((row) => (
              <tr key={row.hostname}>
                <td>
                  <b>{row.hostname}</b>
                </td>
                <td>{row.address}</td>
                <td>{row.source}</td>
                <td>
                  <Pill value={row.outcome} />
                </td>
                <td className="muted">{row.reason}</td>
                <td className="muted">{row.time}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!entries.length && (
          <div className="empty muted">
            {device.hosts.length ? "No matching host entries" : "Unavailable"}
          </div>
        )}
      </div>
      {device.writable && params.has("add") && (
        <AddHost device={device} close={() => setParams({}, { replace: true })} />
      )}
    </div>
  );
}
