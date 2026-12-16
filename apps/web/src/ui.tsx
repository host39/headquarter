import type { Device, Metric } from "@web/model";
import {
  ArrowUp,
  Check,
  Circle,
  CircuitBoard,
  Clock3,
  Database,
  Dot,
  LockKeyhole,
  Monitor,
  Router,
  Server,
  Shield,
  Smartphone,
  Tablet,
  TriangleAlert,
  X,
} from "lucide-react";
import { type ReactNode, useEffect, useId, useRef } from "react";

export function Header({
  title,
  meta,
  children,
}: {
  title: string;
  meta?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <header className="page-head between">
      <div>
        {meta && <div className="muted meta">{meta}</div>}
        <h1>{title}</h1>
      </div>
      <div className="row actions">{children}</div>
    </header>
  );
}
export function Panel({
  title,
  actions,
  children,
  className = "",
}: {
  title: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel ${className}`}>
      <div className="panel-heading between">
        <h2>{title}</h2>
        {actions}
      </div>
      {children}
    </section>
  );
}
const tones = {
  positive: ["Online", "Up", "Applied", "Connected", "Running"],
  negative: ["Failed", "Down", "Error", "Restarting"],
  warning: ["Stale", "Degraded", "Warning", "Disk 81%"],
  highlight: ["Pending", "Pending Approval", "Changes Allowed", "Policy Change", "Update"],
  refused: ["Refused"],
};
const symbols: Record<string, typeof Check> = {
  Online: Dot,
  Connected: Dot,
  Offline: Circle,
  Up: Check,
  Down: X,
  Applied: Check,
  Failed: X,
  Error: X,
  "Read Only": LockKeyhole,
  Refused: LockKeyhole,
  "Changes Allowed": Shield,
  "Policy Change": Shield,
  Stale: Clock3,
  "Pending Approval": Clock3,
  Pending: Clock3,
  Update: ArrowUp,
  Queued: Clock3,
  Warning: TriangleAlert,
  Degraded: TriangleAlert,
  "Disk 81%": TriangleAlert,
};
export function Pill({ value }: { value: string }) {
  const tone = Object.entries(tones).find(([, items]) => items.includes(value))?.[0] ?? "neutral";
  const Icon = symbols[value];
  return (
    <span className={`pill ${tone}`}>
      {Icon && <Icon size={Icon === Dot ? 17 : 12} strokeWidth={Icon === Dot ? 8 : 2} />}
      {value}
    </span>
  );
}
export function DeviceIcon({
  device,
  size = 15,
  plain = false,
}: {
  device: Device;
  size?: number;
  plain?: boolean;
}) {
  const Icon =
    device.id === "nas"
      ? Database
      : {
          "Linux Server": Server,
          "Linux Desktop": Monitor,
          "Raspberry Pi": CircuitBoard,
          "OpenWrt Router": Router,
          "Android Phone": Smartphone,
          "Android Tablet": Tablet,
        }[device.kind];
  return (
    <span className={plain ? "row" : "device-icon"}>
      <Icon size={size} />
    </span>
  );
}
export function MetricBar({ value }: { value: Metric }) {
  if (typeof value !== "number")
    return <span className={value === "Stale" ? "stale" : "muted"}>{value}</span>;
  return (
    <span className="row gauge">
      <span className="track">
        <span
          style={{ width: `${value}%`, background: value >= 80 ? "var(--hq-degraded)" : undefined }}
        />
      </span>
      {value}%
    </span>
  );
}
export function Modal({
  title,
  onClose,
  children,
  width = 560,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  width?: number;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const label = useId();
  useEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
    dialog?.querySelector("input")?.focus();
    return () => dialog?.close();
  }, []);
  return (
    <dialog
      aria-labelledby={label}
      className="modal"
      style={{ width }}
      ref={ref}
      onCancel={onClose}
    >
      <div className="between modal-title">
        <h2 id={label}>{title}</h2>
        <button type="button" aria-label="Close" className="icon-btn" onClick={onClose}>
          <X size={16} />
        </button>
      </div>
      {children}
    </dialog>
  );
}
export function Toggle({
  label,
  checked,
  onChange,
  disabled = false,
}: {
  label: string;
  checked: boolean;
  onChange: (value: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      className="toggle"
      role="switch"
      aria-label={label}
      aria-checked={checked}
      disabled={disabled}
      onClick={() => onChange(!checked)}
    >
      <span />
    </button>
  );
}
export function Segments<T extends string>({
  values,
  value,
  onChange,
}: {
  values: readonly T[];
  value: T;
  onChange: (value: T) => void;
}) {
  return (
    <div className="segments">
      {values.map((option) => (
        <button
          type="button"
          key={option}
          onClick={() => onChange(option)}
          aria-pressed={value === option}
        >
          {option}
        </button>
      ))}
    </div>
  );
}
export function Filter({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: string[];
  onChange: (value: string) => void;
}) {
  return (
    <label className="chip">
      {label}
      <span className="desktop-only">Is</span>
      <b>{value}</b>
      <select aria-label={label} value={value} onChange={(event) => onChange(event.target.value)}>
        {options.map((option) => (
          <option key={option}>{option}</option>
        ))}
      </select>
    </label>
  );
}
