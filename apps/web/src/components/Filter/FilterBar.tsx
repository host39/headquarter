import { Menu } from "@web/components/Menu/Menu";
import type { FC, ReactNode } from "react";
import { LuFilter, LuX } from "react-icons/lu";

type FilterBarProps = {
  /** A search in words, where the list has one. */
  search?: { label: string; value: string; onChange: (value: string) => void };
  children: ReactNode;
};

/** One line of filters. `F` moves to its first control. */
export const FilterBar: FC<FilterBarProps> = ({ search, children }) => (
  <search className="flex min-h-11 min-w-0 flex-1 flex-wrap max-md:basis-full items-center gap-1.5 rounded-lg border border-control bg-surface px-2 py-1 has-[input:focus-visible]:outline-2 has-[input:focus-visible]:outline-accent md:min-h-9.5">
    <LuFilter aria-hidden className="mx-1 text-base text-muted" />
    {children}
    {search && (
      <input
        type="search"
        aria-label={search.label}
        placeholder={search.label}
        value={search.value}
        onChange={(event) => search.onChange(event.currentTarget.value)}
        className="h-9 min-w-32 flex-1 bg-transparent px-1.5 text-sm outline-none placeholder:text-muted md:h-[26px] md:text-[13px]"
      />
    )}
  </search>
);

type FilterProps = {
  name: string;
  /** What the filter shows while it lets everything through, such as `Any`. */
  any: string;
  /** Empty for any. */
  value: string;
  options: [value: string, name: string][];
  onChange: (value: string) => void;
};

/** `Status Is Any`, with the values to choose from. */
export const Filter: FC<FilterProps> = ({ name, any, value, options, onChange }) => {
  const chosen = options.find(([key]) => key === value)?.[1];
  const items = [["", any] as [string, string], ...options];
  return (
    <span className="inline-flex h-9 items-center rounded-md border border-line bg-neutral-tint text-[13px] md:h-[26px]">
      <Menu
        label={name}
        className="h-full rounded-md px-2 whitespace-nowrap"
        items={items.map(([key, label]) => ({
          label,
          checked: key === value || (key === "" && !chosen),
          action: () => onChange(key),
        }))}
      >
        <span className="text-muted">
          {name} <span className="max-md:sr-only">Is </span>
        </span>
        <span className="font-medium">{chosen ?? any}</span>
      </Menu>
      {chosen && (
        <button
          type="button"
          aria-label={`Clear ${name}`}
          className="flex h-full items-center rounded-md pr-2 pl-0.5 text-muted hover:text-fg"
          onClick={() => onChange("")}
        >
          <LuX aria-hidden />
        </button>
      )}
    </span>
  );
};
