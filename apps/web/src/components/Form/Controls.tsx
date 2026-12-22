import { type FC, type InputHTMLAttributes, type ReactNode, useId } from "react";

type FieldProps = { label: string } & InputHTMLAttributes<HTMLInputElement>;

export const Field: FC<FieldProps> = ({ label, ...input }) => {
  const id = useId();
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <label htmlFor={id} className="field-label">
        {label}
      </label>
      <input id={id} className="control" {...input} />
    </div>
  );
};

type SelectProps<Value extends string> = {
  label: string;
  /** Keeps the label for screen readers only. */
  quiet?: boolean;
  value: Value;
  options: [value: Value, name: string][];
  disabled?: boolean;
  onChange: (value: Value) => void;
};

export function Select<Value extends string>({
  label,
  quiet,
  value,
  options,
  disabled,
  onChange,
}: SelectProps<Value>) {
  const id = useId();
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <label htmlFor={id} className={quiet ? "sr-only" : "field-label"}>
        {label}
      </label>
      <select
        id={id}
        className="control pr-1"
        value={value}
        disabled={disabled}
        onChange={(event) => onChange(event.currentTarget.value as Value)}
      >
        {options.map(([key, name]) => (
          <option key={key} value={key}>
            {name}
          </option>
        ))}
      </select>
    </div>
  );
}

type SwitchProps = {
  label: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
};

export const Switch: FC<SwitchProps> = ({ label, checked, disabled, onChange }) => (
  <button
    type="button"
    role="switch"
    aria-checked={checked}
    aria-label={label}
    disabled={disabled}
    onClick={() => onChange(!checked)}
    className={`relative h-6 w-10 shrink-0 rounded-full transition-colors before:absolute before:-inset-2.5 disabled:cursor-not-allowed disabled:opacity-50 md:before:inset-0 ${checked ? "bg-accent" : "bg-control"}`}
  >
    <span
      aria-hidden
      className={`absolute top-0.75 left-0.75 size-4.5 rounded-full bg-white transition-transform ${checked ? "translate-x-4" : ""}`}
    />
  </button>
);

type SettingProps = { name: string; note?: ReactNode; children: ReactNode };

/** A setting on one line: its name, what it means, and its control. */
export const Setting: FC<SettingProps> = ({ name, note, children }) => (
  <div className="list-row flex-wrap justify-between">
    <div className="min-w-0 flex-1">
      <p className="font-medium">{name}</p>
      {note && <p className="text-[13px] text-muted">{note}</p>}
    </div>
    {children}
  </div>
);

type SegmentedProps<Value extends string> = {
  label: string;
  value: Value;
  options: Record<Value, ReactNode>;
  onChange: (value: Value) => void;
};

/** A few choices side by side, one of them in effect. */
export function Segmented<Value extends string>({
  label,
  value,
  options,
  onChange,
}: SegmentedProps<Value>) {
  const name = useId();
  return (
    <fieldset className="inline-flex h-11 shrink-0 overflow-hidden rounded-lg border border-line bg-surface text-[13px] font-medium md:h-8.5">
      <legend className="sr-only">{label}</legend>
      {(Object.entries(options) as [Value, ReactNode][]).map(([key, text]) => (
        <label
          key={key}
          className="flex items-center border-r border-line px-3 last:border-r-0 hover:bg-neutral-tint has-checked:bg-accent-tint has-checked:text-accent-hover has-focus-visible:outline-2 has-focus-visible:-outline-offset-2 has-focus-visible:outline-accent"
        >
          <input
            type="radio"
            name={name}
            className="sr-only"
            checked={key === value}
            onChange={() => onChange(key)}
          />
          {text}
        </label>
      ))}
    </fieldset>
  );
}
