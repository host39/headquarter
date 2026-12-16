import { type App, appSchema, levels } from "@web/model";
import { usePortal } from "@web/portal";
import { IconPicker } from "@web/routes/apps/icons";
import { Modal, Toggle } from "@web/ui";
import { type FormEvent, useState } from "react";

const descriptions = {
  Public: "Anyone, Signed In Or Not",
  "Signed-In Users": "Every Signed-In Account",
  Managers: "Managers And Administrators",
  Administrators: "Administrators Only",
};

function blank(): App {
  return {
    id: crypto.randomUUID(),
    name: "",
    address: "",
    access: "Signed-In Users",
    icon: "",
    health: "/health",
    pinned: false,
    status: null,
    newTab: true,
    logs: null,
  };
}

type Logs = NonNullable<App["logs"]>;
const sources = ["Docker Container", "Podman Container", "Systemd Unit", "Log File"] as const;

function LogFields({ logs, change }: { logs: Logs; change: (value: Logs) => void }) {
  const { devices } = usePortal();
  const field =
    logs.source === "Log File"
      ? "File Path"
      : logs.source === "Systemd Unit"
        ? "Unit"
        : "Container";
  return (
    <div className="log-fields">
      <label>
        Source
        <select
          value={logs.source}
          onChange={(event) =>
            change({ ...logs, source: event.target.value as Logs["source"], target: "" })
          }
        >
          {sources.map((source) => (
            <option key={source}>{source}</option>
          ))}
        </select>
      </label>
      <label>
        Runs On
        <select
          required
          value={logs.device}
          onChange={(event) => change({ ...logs, device: event.target.value })}
        >
          {devices.map((device) => (
            <option key={device.id} value={device.id}>
              {device.name}
            </option>
          ))}
        </select>
      </label>
      <label>
        {field}
        <input
          required
          maxLength={256}
          pattern=".*\S.*"
          value={logs.target}
          onChange={(event) => change({ ...logs, target: event.target.value })}
        />
      </label>
      <label>
        Keep Logs
        <select
          value={logs.days}
          onChange={(event) => change({ ...logs, days: Number(event.target.value) })}
        >
          <option value={0}>Device Default</option>
          {[1, 7, 14, 30, 60, 90, 180, 365].map((days) => (
            <option key={days} value={days}>
              Keep {days} {days === 1 ? "Day" : "Days"}
            </option>
          ))}
        </select>
      </label>
    </div>
  );
}

export function AppEditor({ app, close }: { app?: App; close: () => void }) {
  const { saveApp, deleteApp, devices } = usePortal();
  const [draft, setDraft] = useState(() => app ?? blank());
  const [checking, setChecking] = useState(Boolean(draft.health));
  const [collecting, setCollecting] = useState(Boolean(draft.logs));
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const defaultLogs = { source: sources[0], device: devices[0]?.id ?? "", target: "", days: 0 };

  function patch(values: Partial<App>) {
    setDraft((previous) => ({ ...previous, ...values }));
    setError("");
  }

  function validate() {
    const health = checking ? draft.health.trim() : "";
    const address = draft.address.trim();
    return appSchema.safeParse({
      ...draft,
      address,
      health,
      logs: collecting ? draft.logs : null,
      status: health && health === app?.health && address === app.address ? app.status : null,
    });
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const parsed = validate();
    if (!confirm && !parsed.success) {
      setError("Enter a name, an HTTP or HTTPS address and a valid health check path if enabled.");
      return;
    }
    setBusy(true);
    const saved =
      confirm && app ? await deleteApp(app.id) : parsed.success && (await saveApp(parsed.data));
    if (saved) close();
    else setError("Could not update this app. Try again.");
    setBusy(false);
  }

  return (
    <Modal
      title={confirm ? "Delete App" : app ? "Edit App" : "Add App"}
      onClose={close}
      width={confirm ? 420 : 680}
    >
      <form className="app-editor" onSubmit={submit}>
        {confirm ? (
          <p>
            Delete <strong>{app?.name}</strong> from Headquarter? This removes it for everyone.
          </p>
        ) : (
          <>
            <div className="app-identity">
              <label>
                Name
                <input
                  required
                  maxLength={100}
                  pattern=".*\S.*"
                  value={draft.name}
                  onChange={(event) => patch({ name: event.target.value })}
                />
              </label>
              <label>
                Address
                <input
                  required
                  type="url"
                  placeholder="https://"
                  maxLength={2000}
                  value={draft.address}
                  onChange={(event) => patch({ address: event.target.value })}
                />
              </label>
            </div>
            <IconPicker app={draft} choose={(icon) => patch({ icon })} />
            <fieldset>
              <legend>Who Can See This</legend>
              <div className="access-options">
                {levels.map((level) => (
                  <label key={level}>
                    <input
                      type="radio"
                      name="access"
                      value={level}
                      checked={draft.access === level}
                      onChange={() => patch({ access: level })}
                    />
                    <span>
                      <strong>{level}</strong>
                      <small>{descriptions[level]}</small>
                    </span>
                  </label>
                ))}
              </div>
            </fieldset>
            <div className="row app-option">
              <span>Health Check</span>
              {checking && (
                <input
                  required
                  maxLength={256}
                  aria-label="Health Check Path"
                  placeholder="/health"
                  value={draft.health}
                  onChange={(event) => patch({ health: event.target.value })}
                />
              )}
              <Toggle
                label="Health Check"
                checked={checking}
                onChange={(value) => {
                  setChecking(value);
                  if (value && !draft.health) patch({ health: "/health" });
                }}
              />
            </div>
            <div className="app-option">
              <div className="between">
                Collect Logs
                <Toggle
                  label="Collect Logs"
                  checked={collecting}
                  onChange={(value) => {
                    if (value && !draft.logs) patch({ logs: defaultLogs });
                    setCollecting(value);
                  }}
                />
              </div>
              {collecting && draft.logs && (
                <LogFields logs={draft.logs} change={(logs) => patch({ logs })} />
              )}
            </div>
            <div className="between app-option">
              Open In New Tab
              <Toggle
                label="Open In New Tab"
                checked={draft.newTab}
                onChange={(newTab) => patch({ newTab })}
              />
            </div>
          </>
        )}
        {error && (
          <p className="danger" role="alert">
            {error}
          </p>
        )}
        <div className="row app-actions">
          {app && !confirm && (
            <button type="button" className="danger" onClick={() => setConfirm(true)}>
              Delete App
            </button>
          )}
          <button
            type="button"
            className="btn"
            onClick={() => (confirm ? setConfirm(false) : close())}
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={busy}
            className={confirm ? "btn confirm-delete" : "btn primary"}
          >
            {confirm ? "Delete App" : app ? "Save" : "Add App"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
