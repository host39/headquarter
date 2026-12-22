import { type FC, Fragment, type KeyboardEvent, type ReactNode, useId, useRef } from "react";
import { LuCheck, LuChevronDown, LuEllipsis } from "react-icons/lu";
import { Link } from "react-router-dom";

export type MenuItem = {
  label: string;
  icon?: ReactNode;
  /** What it does, or where it goes. */
  action: (() => void) | string;
  /** For choices: whether it is the one in effect. */
  checked?: boolean;
  /** Set apart from the items above it. */
  apart?: boolean;
  danger?: boolean;
};

type MenuProps = {
  label: string;
  items: MenuItem[];
  /** The button's content; three dots without it. */
  children?: ReactNode;
  className?: string;
};

const GAP = 4;

/** A button with a list of actions or choices, drawn above everything else. */
export const Menu: FC<MenuProps> = ({ label, items, children, className }) => {
  const id = useId();
  const button = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLDivElement>(null);

  const choices = () => [
    ...(list.current?.querySelectorAll<HTMLElement>("[role^=menuitem]") ?? []),
  ];

  const place = () => {
    const anchor = button.current?.getBoundingClientRect();
    const popover = list.current;
    if (!anchor || !popover) return;
    const { width, height } = popover.getBoundingClientRect();
    const below = anchor.bottom + GAP + height < window.innerHeight;
    const right = anchor.left + width < window.innerWidth - GAP;
    popover.style.top = `${below ? anchor.bottom + GAP : Math.max(GAP, anchor.top - height - GAP)}px`;
    popover.style.left = `${right ? anchor.left : Math.max(GAP, anchor.right - width)}px`;
  };

  const step = (event: KeyboardEvent) => {
    const by = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (!by) return;
    event.preventDefault();
    const all = choices();
    const at = all.indexOf(document.activeElement as HTMLElement);
    all[(at + by + all.length) % all.length]?.focus();
  };

  const content = ({ label: text, icon, checked }: MenuItem) => (
    <>
      {icon}
      <span className="flex-1">{text}</span>
      {checked && <LuCheck aria-hidden className="text-accent" />}
    </>
  );

  return (
    <>
      <button
        ref={button}
        type="button"
        className={className ?? "icon-button border border-line bg-surface"}
        aria-label={children ? undefined : label}
        aria-haspopup="menu"
        popoverTarget={id}
      >
        {children ?? <LuEllipsis aria-hidden />}
      </button>
      <div
        ref={list}
        id={id}
        popover="auto"
        role="menu"
        aria-label={label}
        tabIndex={-1}
        onKeyDown={step}
        onToggle={(event) => {
          if (event.newState !== "open") return;
          place();
          const all = choices();
          (all.find((item) => item.ariaChecked === "true") ?? all[0])?.focus();
        }}
        className="popover w-max min-w-44"
      >
        {items.map((item) => {
          const classes = `menu-item ${item.danger ? "text-ember" : ""}`;
          return (
            <Fragment key={item.label}>
              {item.apart && <hr className="mx-3 my-1.5 border-line" />}
              {typeof item.action === "string" ? (
                <Link
                  role="menuitem"
                  to={item.action}
                  className={classes}
                  onClick={() => list.current?.hidePopover()}
                >
                  {content(item)}
                </Link>
              ) : (
                <button
                  type="button"
                  {...(item.checked === undefined
                    ? { role: "menuitem" }
                    : { role: "menuitemradio", "aria-checked": item.checked })}
                  className={classes}
                  onClick={() => {
                    list.current?.hidePopover();
                    if (typeof item.action === "function") item.action();
                  }}
                >
                  {content(item)}
                </button>
              )}
            </Fragment>
          );
        })}
      </div>
    </>
  );
};

type ChoiceProps<Value extends string> = {
  label: string;
  value: Value;
  options: Record<Value, string>;
  onChange: (value: Value) => void;
};

/** A button that shows the choice in effect and offers the others. */
export function Choice<Value extends string>({
  label,
  value,
  options,
  onChange,
}: ChoiceProps<Value>) {
  return (
    <Menu
      label={label}
      className="inline-flex h-11 items-center gap-2 rounded-lg border border-line bg-surface px-3 text-[13px] font-medium whitespace-nowrap hover:bg-neutral-tint md:h-[30px]"
      items={(Object.entries(options) as [Value, string][]).map(([key, name]) => ({
        label: name,
        checked: key === value,
        action: () => onChange(key),
      }))}
    >
      <span className="sr-only">{label}: </span>
      {options[value]}
      <LuChevronDown aria-hidden />
    </Menu>
  );
}
