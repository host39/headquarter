import type { Device, LogConfig } from "@web/model";
import { usePortal, usePreference } from "@web/portal";
import { AppIcon } from "@web/routes/apps/icons";
import { Panel, Toggle } from "@web/ui";
import { Plus } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

type Source = LogConfig["sources"][number];

function SourceRow({ source, change }: { source: Source; change: (source: Source) => void }) {
  const { description, name, enabled, days, minimum } = source;
  const installed = description !== "Not Installed";
  return (
    <div className="source-row">
      <div className="between">
        <div>
          {name}
          <code>{description}</code>
        </div>
        <Toggle
          label={`${name} ${description}`}
          disabled={!installed}
          checked={enabled}
          onChange={(enabled) => change({ ...source, enabled })}
        />
      </div>
      {installed && (
        <div className="row">
          <select
            aria-label={`${name} retention`}
            disabled={!enabled}
            value={days}
            onChange={(event) => change({ ...source, days: Number(event.target.value) })}
          >
            {[1, 7, 14, 30, 60, 90].map((value) => (
              <option value={value} key={value}>
                Keep {value} {value === 1 ? "Day" : "Days"}
              </option>
            ))}
          </select>
          <select
            aria-label={`${name} minimum level`}
            disabled={!enabled}
            value={minimum}
            onChange={(event) => change({ ...source, minimum: event.target.value })}
          >
            {["All Levels", "Info And Above", "Warning And Above", "Errors Only"].map((label) => (
              <option key={label}>{label}</option>
            ))}
          </select>
        </div>
      )}
    </div>
  );
}

export function Sources({ device }: { device: Device }) {
  const { apps, logConfig, notify, canManage } = usePortal();
  const config = logConfig[device.id];
  const [sources, setSources] = usePreference<Source[]>(
    `sources-${device.id}`,
    config?.sources ?? []
  );
  const [adding, setAdding] = useState(false);
  const overrides = apps.filter((app) => app.logs?.device === device.id && app.logs.days);
  function update(next: Source[]) {
    setSources(next);
    notify("Sample preferences saved in this browser");
  }
  return (
    <Panel
      title="Log Sources"
      className="log-sources"
      actions={
        <span className="muted">
          {config && config.stored !== "Unavailable"
            ? `${config.stored} Stored`
            : "Storage Unavailable"}
        </span>
      }
    >
      {!config && <p className="muted">Sources Unavailable</p>}
      {sources.map((source) => (
        <SourceRow
          key={source.description}
          source={source}
          change={(value) => update(sources.map((item) => (item === source ? value : item)))}
        />
      ))}
      {config &&
        canManage &&
        (adding ? (
          <form
            className="file-form"
            onSubmit={(event) => {
              event.preventDefault();
              const path = String(new FormData(event.currentTarget).get("path")).trim();
              if (sources.some((source) => source.description === path)) {
                notify("This log file is already listed");
                return;
              }
              update([
                ...sources,
                {
                  name: "Log Files",
                  description: path,
                  enabled: true,
                  days: 30,
                  minimum: "All Levels",
                },
              ]);
              setAdding(false);
            }}
          >
            <input
              name="path"
              aria-label="Log File Path"
              required
              pattern="/.+"
              maxLength={256}
              placeholder="/var/log/nginx/*.log"
            />
            <div className="row">
              <button className="btn small" type="button" onClick={() => setAdding(false)}>
                Cancel
              </button>
              <button type="submit" className="btn primary small">
                Add
              </button>
            </div>
          </form>
        ) : (
          <button className="btn small" type="button" onClick={() => setAdding(true)}>
            <Plus size={14} />
            Add Log File
          </button>
        ))}
      {overrides.length > 0 && (
        <div className="source-overrides">
          <strong>App Overrides</strong>
          {overrides.map((app) => (
            <Link
              key={app.id}
              className="between"
              to={canManage ? `/apps/manage?edit=${app.id}` : "/apps"}
            >
              <span className="row">
                <AppIcon app={app} size={20} />
                {app.name}
              </span>
              <span className="muted">Keep {app.logs?.days} Days</span>
            </Link>
          ))}
        </div>
      )}
    </Panel>
  );
}
