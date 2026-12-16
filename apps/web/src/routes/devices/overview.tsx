import type { Device, Metric } from "@web/model";
import { MetricBar, Panel, Pill, Segments } from "@web/ui";
import type { ReactNode } from "react";
import { useState } from "react";

const ranges = { "1H": 12, "24H": 72, "7D": 120, "30D": 180 };
type Range = keyof typeof ranges;
function Chart({
  label,
  values,
  range,
  latest,
}: {
  label: string;
  values: number[];
  range: Range;
  latest: Metric;
}) {
  const samples = values.slice(-ranges[range]);
  if (typeof latest !== "number" || samples.length < 2)
    return (
      <div className="between">
        <b>{label}</b>
        <span className="muted">{typeof latest === "number" ? "Unavailable" : latest}</span>
      </div>
    );
  const points = samples
    .map((value, index) => `${(index * 330) / (samples.length - 1)},${112 - value * 1.12}`)
    .join(" ");
  const color = label === "Memory" ? "var(--hq-up)" : "var(--hq-accent)";
  return (
    <div className="chart">
      <div className="between">
        <strong>{label}</strong>
        <span className="muted">
          Now {latest}% · Peak {Math.max(...samples)}%
        </span>
      </div>
      <div className="plot">
        <div className="axis">
          <span>100%</span>
          <span>50%</span>
          <span>0%</span>
        </div>
        <svg
          viewBox="0 0 330 112"
          preserveAspectRatio="none"
          role="img"
          aria-label={`${label} · ${range} · now ${latest}%`}
        >
          <title>
            {label} · {range}
          </title>
          <polygon fill={color} opacity=".13" points={`0,112 ${points} 330,112`} />
          <polyline
            stroke={color}
            strokeWidth="1.5"
            vectorEffect="non-scaling-stroke"
            fill="none"
            points={points}
          />
        </svg>
      </div>
      <div className="between times">
        <span>−{range}</span>
        <span>
          −{Number.parseInt(range, 10) / 2}
          {range.slice(-1)}
        </span>
        <span>Now</span>
      </div>
    </div>
  );
}
export function History({ device, all = false }: { device: Device; all?: boolean }) {
  const [range, setRange] = useState<Range>("24H");
  const metrics: Record<string, Metric> = device.kind.startsWith("Android")
    ? { Battery: device.battery, Memory: device.memory }
    : { CPU: device.cpu, Memory: device.memory };
  if (all) metrics.Disk = device.disk;
  return (
    <Panel
      title={all ? "History" : Object.keys(metrics).join(" And ")}
      className="metrics"
      actions={
        <Segments values={Object.keys(ranges) as Range[]} value={range} onChange={setRange} />
      }
    >
      <div className="charts">
        {Object.entries(metrics).map(([label, latest]) => (
          <Chart
            key={label}
            label={label}
            values={device.history[label]}
            latest={latest}
            range={range}
          />
        ))}
      </div>
    </Panel>
  );
}
export function Facts({ title, values }: { title: string; values: Record<string, ReactNode> }) {
  return (
    <section className="panel padded facts">
      <h2>{title}</h2>
      {Object.entries(values).map(([label, value]) => (
        <div className="between item" key={label}>
          <span className="muted">{label}</span>
          <span>{value}</span>
        </div>
      ))}
    </section>
  );
}
function Network({ device }: { device: Device }) {
  return (
    <section className="panel padded network">
      <h2>Network</h2>
      {device.network.map((row) => (
        <div key={row.address} className="between item">
          <div>
            <strong>{row.address}</strong>
            <small>{row.kind}</small>
          </div>
          <code>{row.port}</code>
        </div>
      ))}
      {!device.network.length && <p>Unavailable</p>}
      <div className="between item">
        <span className="muted">DNS Servers</span>
        {device.dns}
      </div>
    </section>
  );
}
function Disks({ device }: { device: Device }) {
  const [metric, setMetric] = useState("Used");
  if (!device.mounts.length)
    return <Facts title="Storage" values={{ Disk: <MetricBar value={device.disk} /> }} />;
  return (
    <Panel
      title="Disk Per Mount"
      className="mounts"
      actions={
        <select
          className="small"
          aria-label="Storage metric"
          value={metric}
          onChange={(event) => setMetric(event.target.value)}
        >
          <option>Used</option>
          <option>Free</option>
        </select>
      }
    >
      <table className="list-table">
        <thead>
          <tr>
            <th>Mount</th>
            <th>Device</th>
            <th>{metric}</th>
            <th>Space Used</th>
          </tr>
        </thead>
        <tbody>
          {device.mounts.map((row) => (
            <tr key={row.mount}>
              <td>
                <b>{row.mount}</b>
              </td>
              <td className="muted">{row.device}</td>
              <td>
                <MetricBar value={metric === "Used" ? row.used : 100 - row.used} />
              </td>
              <td className="muted">{row.space}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Panel>
  );
}
export function Overview({ device }: { device: Device }) {
  const running = device.containers.filter((container) => container.state === "Running").length;
  const health: Record<string, ReactNode> = {
    ...device.health,
    Battery: typeof device.battery === "number" ? `${device.battery}%` : device.battery,
  };
  if (device.containers.length)
    health[device.id === "nas" ? "Podman" : "Docker"] =
      `${device.containers.length} Containers, ${running} Running`;
  return (
    <div className="split overview">
      <div className="stack">
        <History device={device} />
        <Disks device={device} />
      </div>
      <div className="stack">
        <Network device={device} />
        <Facts title="Health" values={health} />
        {!!Object.keys(device.versions).length && (
          <Facts title="host39 Apps" values={device.versions} />
        )}
      </div>
    </div>
  );
}
export function Containers({ device }: { device: Device }) {
  return (
    <Panel title="Containers">
      <div className="padded">
        {device.containers.map((row) => (
          <div key={row.name} className="item between">
            <div>
              <strong>{row.name}</strong>
              <small>
                {row.image} · {row.restarts} restarts
              </small>
            </div>
            <Pill value={row.state} />
          </div>
        ))}
      </div>
    </Panel>
  );
}
