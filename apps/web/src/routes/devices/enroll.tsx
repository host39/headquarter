import { usePortal, usePreference } from "@web/portal";
import { Modal, Segments, Toggle } from "@web/ui";
import { Plus } from "lucide-react";
import { useState } from "react";

export const expiry = ["15 Minutes", "1 Hour", "24 Hours"];
export const defaults = { expiry: "1 Hour", readOnly: true, approval: true };
export function EnrollButton() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" className="btn primary" onClick={() => setOpen(true)}>
        <Plus size={15} />
        Enroll Device
      </button>
      {open && <Enroll close={() => setOpen(false)} />}
    </>
  );
}
export function Enroll({ close }: { close: () => void }) {
  const { person, devices, copy, record } = usePortal();
  const [config] = usePreference("enrollment", defaults);
  const [settings, setSettings] = useState(config);
  const [name, setName] = useState("");
  const [kind, setKind] = useState("Linux");
  const [owner, setOwner] = useState(person);
  const [token, setToken] = useState("");
  return (
    <Modal title="Enroll Device" onClose={close}>
      {token ? (
        <>
          <div className="dialog-body stack">
            <h3>
              {name} · {kind}
            </h3>
            <span>
              {owner} · {settings.readOnly ? "Read Only" : "Changes Requested"} ·{" "}
              {settings.approval ? "Approval Required" : "No Approval Required"}
            </span>
            <code>{token}</code>
            <p className="muted">Sample token only. No device will connect.</p>
          </div>
          <footer className="dialog-footer">
            <button type="button" className="btn" onClick={close}>
              Close
            </button>
            <button type="button" className="btn primary" onClick={() => copy(token)}>
              Copy Token
            </button>
          </footer>
        </>
      ) : (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            setToken(`SAMPLE-${crypto.randomUUID().slice(0, 8).toUpperCase()}`);
            record({
              device: name,
              action: `Created sample token, expires in ${settings.expiry}`,
              outcome: "Done",
              reason: "",
            });
          }}
        >
          <div className="dialog-body stack">
            <label>
              Device Name
              <input
                required
                maxLength={64}
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="Study Laptop"
              />
            </label>
            <div className="field">
              Device Type
              <Segments
                values={["Linux", "OpenWrt Router", "Android"]}
                value={kind}
                onChange={setKind}
              />
            </div>
            <div className="pair">
              <label>
                Owner
                <select value={owner} onChange={(event) => setOwner(event.target.value)}>
                  {[...new Set(devices.map((device) => device.owner))].map((value) => (
                    <option key={value}>{value}</option>
                  ))}
                </select>
              </label>
              <label>
                Token Expires
                <select
                  value={settings.expiry}
                  onChange={(event) => setSettings({ ...settings, expiry: event.target.value })}
                >
                  {expiry.map((value) => (
                    <option key={value} value={value}>
                      In {value}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <div className="between item">
              <span>
                Read Only<small>Headquarter can view but not change this device.</small>
              </span>
              <Toggle
                label="Read Only"
                checked={settings.readOnly}
                onChange={(readOnly) => setSettings({ ...settings, readOnly })}
              />
            </div>
            <div className="between item">
              <span>
                Require Approval
                <small>An administrator approves the device after it connects.</small>
              </span>
              <Toggle
                label="Require Approval"
                checked={settings.approval}
                onChange={(approval) => setSettings({ ...settings, approval })}
              />
            </div>
          </div>
          <footer className="dialog-footer">
            <button type="button" className="btn" onClick={close}>
              Cancel
            </button>
            <button type="submit" disabled={!name.trim()} className="btn primary">
              Create Token
            </button>
          </footer>
        </form>
      )}
    </Modal>
  );
}
