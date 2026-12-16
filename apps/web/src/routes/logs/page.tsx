import { pollLogs } from "@web/api/demo";
import { PageTitle } from "@web/components/Layout/PageTitle";
import type { Device, LogLine } from "@web/model";
import { download, usePortal } from "@web/portal";
import { AppIcon } from "@web/routes/apps/icons";
import { Sources } from "@web/routes/logs/sources";
import { Filter, Header, Panel, Pill, Segments } from "@web/ui";
import { Download, Funnel, Pause, Server, Settings } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import "@web/routes/logs/logs.css";

const minute = 60_000;
const periods = new Map([
  ["Last 15 Minutes", 15],
  ["Last 1 Hour", 60],
  ["Last 2 Hours", 120],
]);
const severities = ["Info", "Warning", "Error"] as const;
const all = "All Devices And Apps";
function clock(time: number) {
  return new Date(time).toTimeString().slice(0, 8);
}
function format(line: LogLine) {
  return [
    new Date(line.time).toISOString(),
    line.level,
    line.device,
    line.source,
    line.origin,
    line.message,
  ].join("\t");
}

function Volume({ lines, minutes, end }: { lines: LogLine[]; minutes: number; end: number }) {
  const bins = Array.from({ length: minutes }, () => ({ Info: 0, Warning: 0, Error: 0 }));
  for (const line of lines) {
    const bucket = bins[minutes - 1 - Math.floor((end - line.time) / minute)];
    if (bucket) bucket[line.level]++;
  }
  const max = Math.max(1, ...bins.map((bin) => bin.Info + bin.Warning + bin.Error));
  const legend = (
    <div className="row legend">
      {severities.map((level) => (
        <span key={level}>
          <i data-level={level} />
          {level}
        </span>
      ))}
    </div>
  );
  return (
    <Panel title="Volume" actions={legend} className="volume">
      <div className="histogram">
        {bins.map((bin, index) => {
          const label = clock(end - (minutes - index) * minute);
          return (
            <div
              key={label}
              title={`${label} · ${bin.Info} info, ${bin.Warning} warning, ${bin.Error} error`}
            >
              {severities.map((level) => (
                <i
                  key={level}
                  data-level={level}
                  style={{ height: `${(100 * bin[level]) / max}%` }}
                />
              ))}
            </div>
          );
        })}
      </div>
      <div className="between time-axis">
        {[4, 3, 2, 1, 0].map((step) => (
          <span key={step}>{clock(end - (step * minutes * minute) / 4).slice(0, 5)}</span>
        ))}
      </div>
    </Panel>
  );
}

function LogRow({ line, device, around }: { line: LogLine; device?: Device; around: () => void }) {
  const { devices, copy, apps } = usePortal();
  const [expanded, setExpanded] = useState(false);
  const host = devices.find((item) => item.id === line.device);
  const app = apps.find((item) => item.name === line.source);
  return (
    <>
      <button
        className="log-grid log-entry"
        type="button"
        aria-expanded={expanded}
        onClick={() => setExpanded(!expanded)}
      >
        <code>{clock(line.time)}</code>
        <span>
          <Pill value={line.level} />
        </span>
        {!device && (
          <span className="row">
            {app ? <AppIcon app={app} size={18} /> : <Server size={14} />}
            {line.source}
          </span>
        )}
        <code>
          {!device && app && `${host?.name} · `}
          {line.origin}
        </code>
        <code className="line-text">{line.message}</code>
      </button>
      {expanded && (
        <section className="expanded-line">
          <code>{line.message}</code>
          <div className="row">
            <span>
              Device <b>{host?.name ?? line.device}</b>
            </span>
            <span>
              Source <b>{line.source}</b>
            </span>
            <span>
              Origin <b>{line.origin}</b>
            </span>
          </div>
          <div className="row">
            <button className="btn small" type="button" onClick={around}>
              Show Lines Around This
            </button>
            <button className="btn small" type="button" onClick={() => copy(format(line))}>
              Copy Line
            </button>
            {!device && host && (
              <Link
                className="btn small"
                to={
                  host.kind === "OpenWrt Router"
                    ? `/logs?device=${line.device}`
                    : `/devices/${line.device}/logs`
                }
              >
                Open Device Logs
              </Link>
            )}
          </div>
        </section>
      )}
    </>
  );
}

function LineList({ device, rows, lines }: { device?: Device; rows: LogLine[]; lines: LogLine[] }) {
  const [around, setAround] = useState<LogLine>();
  const [limit, setLimit] = useState(50);
  const index = around ? lines.indexOf(around) : -1;
  const context = index >= 0;
  const shown = context ? lines.slice(Math.max(0, index - 4), index + 5) : rows.slice(0, limit);
  return (
    <div className="line-list">
      {context && (
        <div className="between nearby">
          Around {clock(lines[index].time)}
          <button className="btn small" type="button" onClick={() => setAround(undefined)}>
            Back to Results
          </button>
        </div>
      )}
      <div className="log-grid log-columns">
        <span>Time</span>
        <span>Level</span>
        {!device && <span>Source</span>}
        <span>Origin</span>
        <span>Message</span>
      </div>
      {shown.map((line) => (
        <LogRow key={line.time} line={line} device={device} around={() => setAround(line)} />
      ))}
      {shown.length === 0 && <p className="empty muted">No log lines match.</p>}
      {!context && limit < rows.length && (
        <button type="button" className="more-logs" onClick={() => setLimit(limit + 50)}>
          Show More
        </button>
      )}
    </div>
  );
}

function useLogFeed() {
  const { logs } = usePortal();
  const [lines, setLines] = useState(logs);
  const [live, setLive] = useState(false);
  const [error, setError] = useState(false);
  useEffect(() => {
    if (!live) return;
    const controller = new AbortController();
    let timer: number;
    async function poll() {
      try {
        const next = await pollLogs(controller.signal);
        if (controller.signal.aborted) return;
        setLines((previous) => [next, ...previous.slice(0, 999)]);
        timer = window.setTimeout(poll, 3000);
      } catch {
        if (controller.signal.aborted) return;
        setLive(false);
        setError(true);
      }
    }
    poll();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [live]);
  const control = (
    <button
      className="btn live"
      type="button"
      aria-pressed={live}
      onClick={() => {
        setLive(!live);
        setError(false);
      }}
    >
      {live ? <Pause size={13} /> : <i />}
      {live ? "Pause" : error ? "Retry Live" : "Live"}
    </button>
  );
  return { lines, control };
}

function DeviceLogs({ device }: { device: Device }) {
  const [level, setLevel] = useState("All");
  const { lines, control } = useLogFeed();
  const scoped = lines.filter((line) => line.device === device.id);
  const rows = scoped.filter((line) => level === "All" || level === `${line.level}s`);
  const actions = (
    <div className="row">
      <Segments values={["All", "Warnings", "Errors"]} value={level} onChange={setLevel} />
      {control}
      <Link className="btn small" to={`/logs?device=${device.id}`}>
        Open In Logs
      </Link>
    </div>
  );
  return (
    <div className="device-logs">
      <Panel title="Recent Logs" actions={actions}>
        <LineList key={level} device={device} lines={scoped} rows={rows} />
      </Panel>
      <Sources device={device} />
    </div>
  );
}

export function Logs({ device }: { device?: Device }) {
  return device ? <DeviceLogs key={device.id} device={device} /> : <GlobalLogs />;
}

function GlobalLogs() {
  const { lines, control } = useLogFeed();
  const { devices } = usePortal();
  const [params, setParams] = useSearchParams();
  const [period, setPeriod] = useState("Last 1 Hour");
  const [level, setLevel] = useState("Info And Above");
  const [text, setText] = useState("");
  const host = devices.find((item) => item.id === params.get("device"));
  const source = host?.name ?? params.get("source") ?? all;
  const minutes = periods.get(period) ?? 60;
  const end = lines[0]?.time ?? Date.now();
  const options = Array.from(
    new Set([all, ...devices.map((item) => item.name), ...lines.map((line) => line.source)])
  );
  const filtered = lines.filter((line) => {
    if (end - line.time >= minutes * minute) return false;
    if (host ? line.device !== host.id : source !== all && source !== line.source) return false;
    if (level === "Errors Only" && line.level !== "Error") return false;
    if (level === "Warning And Above" && line.level === "Info") return false;
    return format(line).toLowerCase().includes(text.toLowerCase().trim());
  });
  function select(value: string) {
    const item = devices.find((device) => device.name === value);
    setParams(item ? { device: item.id } : value === all ? {} : { source: value });
  }
  return (
    <>
      <PageTitle page="Logs" />
      <Header title="Logs" meta={`${filtered.length.toLocaleString()} Lines In The ${period}`}>
        {control}
        <button
          type="button"
          className="btn"
          disabled={!filtered.length}
          onClick={() => download("headquarter.log", filtered.map(format).join("\n"))}
        >
          <Download size={15} />
          Download
        </button>
        <Link className="btn" to="/settings?section=history">
          <Settings size={15} />
          Log Settings
        </Link>
      </Header>
      <div className="log-filters row">
        <Funnel size={15} />
        <Filter label="Time" value={period} options={[...periods.keys()]} onChange={setPeriod} />
        <Filter
          label="Level"
          value={level}
          options={["Info And Above", "Warning And Above", "Errors Only"]}
          onChange={setLevel}
        />
        <Filter label="Source" value={source} options={options} onChange={select} />
        <input
          aria-label="Search Logs"
          type="search"
          placeholder="Search Logs"
          value={text}
          onChange={(event) => setText(event.target.value)}
        />
      </div>
      <Volume lines={filtered} end={end} minutes={minutes} />
      <div className="panel">
        <LineList key={[period, level, source, text].join("/")} lines={lines} rows={filtered} />
      </div>
    </>
  );
}
