import { hasRole, type UserResponse } from "@rsauth/contracts";
import { signOut } from "@web/auth/account";
import { isAdministrator, ROLES, useUser } from "@web/auth/session";
import { ChangeDialog } from "@web/components/Device/ChangeDialog";
import { EnrollDialog } from "@web/components/Device/EnrollDialog";
import { Menu, type MenuItem } from "@web/components/Menu/Menu";
import { SearchDialog } from "@web/components/Search/SearchDialog";
import { ShortcutsDialog } from "@web/components/Search/ShortcutsDialog";
import { FailingJobs } from "@web/components/Shell/FailingJobs";
import { Avatar, Logo } from "@web/components/Shell/Logo";
import { type Opened, ShellContext } from "@web/components/Shell/ShellContext";
import { StaleData } from "@web/components/Shell/StaleData";
import { IN_APP, thisPhoneLink } from "@web/lib/phone";
import { useShortcut, useShortcuts } from "@web/lib/shortcuts";
import { initials } from "@web/lib/text";
import path from "@web/routes/path";
import { type FC, type ReactNode, useState } from "react";
import {
  LuActivity,
  LuAlignLeft,
  LuBell,
  LuBox,
  LuCircleHelp,
  LuEllipsis,
  LuHouse,
  LuLayoutGrid,
  LuLogOut,
  LuMonitor,
  LuSearch,
  LuSettings,
  LuSmartphone,
} from "react-icons/lu";
import { NavLink, Outlet, useNavigate } from "react-router-dom";

type Place = { to: string; name: string; icon: ReactNode };

const HOME = { to: path.home, name: "Home", icon: <LuHouse aria-hidden /> };
const DEVICES = { to: path.devices, name: "Devices", icon: <LuMonitor aria-hidden /> };
const APPS = { to: path.apps, name: "Apps", icon: <LuLayoutGrid aria-hidden /> };
const ALERTS = { to: path.alerts, name: "Alerts", icon: <LuBell aria-hidden /> };
const ACTIVITY = { to: path.activity, name: "Activity", icon: <LuActivity aria-hidden /> };
const LOGS = { to: path.logs, name: "Logs", icon: <LuAlignLeft aria-hidden /> };
const SETTINGS = { to: path.settings, name: "Settings", icon: <LuSettings aria-hidden /> };

/** They do not fit into the bar of a phone, so its menu has them. */
const IN_PHONE_MENU: Place[] = [ALERTS, ACTIVITY, LOGS];

/** In the Android app the bars also lead to its own screen, before the last place. */
function withThisPhone(places: Place[], bar: Place[]): Place[] {
  if (!IN_APP) return places;
  const to = thisPhoneLink(bar.map((place) => place.to));
  const phone = { to, name: "This Phone", icon: <LuSmartphone aria-hidden /> };
  return [...places.slice(0, -1), phone, ...places.slice(-1)];
}

/** People with the User role see their apps and their own devices. */
function placesOf(user: UserResponse): Place[] {
  if (!hasRole(user.role, "manager")) return [DEVICES, APPS, ALERTS];
  return [HOME, DEVICES, APPS, ALERTS, ACTIVITY, LOGS];
}

const nameOf = ({ displayName, username }: UserResponse) => displayName || username;

const Sidebar: FC<{
  places: Place[];
  user: UserResponse;
  menu: MenuItem[];
  onSearch: () => void;
}> = ({ places, user, menu, onSearch }) => (
  <aside className="sticky top-0 hidden h-dvh w-62 shrink-0 flex-col border-r border-line bg-sidebar px-3.5 pt-4.5 pb-3 md:flex">
    <div className="mb-4 pl-1.5">
      <Logo />
    </div>
    <button
      type="button"
      onClick={onSearch}
      className="mb-3 flex h-9 items-center gap-2.5 rounded-lg border border-line bg-surface px-3.5 text-muted hover:text-fg"
    >
      <LuSearch aria-hidden />
      <span className="flex-1 text-left">Search</span>
      <kbd className="rounded border border-line px-1.5 font-sans text-[11px]">Ctrl K</kbd>
    </button>
    <nav aria-label="Main" className="flex flex-col gap-1">
      {places.map(({ to, name, icon }) => (
        <NavLink
          key={to}
          to={to}
          end={to === path.home}
          className="flex h-9.5 items-center gap-3 rounded-lg px-2.5 font-medium hover:bg-neutral-tint aria-[current=page]:bg-accent-tint aria-[current=page]:text-accent-hover [&_svg]:text-base"
        >
          {icon}
          {name}
        </NavLink>
      ))}
    </nav>
    <div className="mt-auto border-t border-line pt-3">
      <Menu
        label="Account"
        items={menu}
        className="flex w-full items-center gap-2.5 rounded-lg p-1.5 text-left hover:bg-neutral-tint"
      >
        <Avatar letters={initials(nameOf(user))} />
        <span className="min-w-0 flex-1">
          <span className="block truncate font-medium">{nameOf(user)}</span>
          <span className="block text-xs text-muted">{ROLES[user.role]}</span>
        </span>
        <LuEllipsis aria-hidden className="mr-1" />
      </Menu>
    </div>
  </aside>
);

const TopBar: FC<{ user: UserResponse; menu: MenuItem[]; onSearch: () => void }> = ({
  user,
  menu,
  onSearch,
}) => (
  <header className="flex items-center gap-2 px-4 pt-3 pb-1 md:hidden">
    <div className="flex-1">
      <Logo />
    </div>
    <button
      type="button"
      aria-label="Search"
      onClick={onSearch}
      className="icon-button border border-line bg-surface"
    >
      <LuSearch aria-hidden />
    </button>
    <Menu label="Account" items={menu} className="icon-button rounded-full">
      <span className="sr-only">Account</span>
      <Avatar letters={initials(nameOf(user))} />
    </Menu>
  </header>
);

const BottomBar: FC<{ places: Place[] }> = ({ places }) => (
  <nav
    aria-label="Main"
    className="fixed inset-x-0 bottom-0 z-10 flex border-t border-line bg-surface pb-[env(safe-area-inset-bottom)] md:hidden"
  >
    {places.map(({ to, name, icon }) => (
      <NavLink
        key={to}
        to={to}
        end={to === path.home}
        className="group flex h-16 flex-1 flex-col items-center justify-center gap-0.5 text-[11px] font-medium text-muted aria-[current=page]:text-accent-hover"
      >
        <span className="flex h-7 w-13 items-center justify-center rounded-full text-lg group-aria-[current=page]:bg-accent-tint">
          {icon}
        </span>
        {name}
      </NavLink>
    ))}
  </nav>
);

/** The frame of every screen for signed-in people, with the dialogs they all share. */
export const Shell: FC = () => {
  const user = useUser();
  const navigate = useNavigate();
  const [opened, setOpened] = useState<Opened>();
  const close = () => setOpened(undefined);
  const administrator = isAdministrator(user);
  const places = placesOf(user);
  const search = () => setOpened({ what: "search" });
  const visit = (place: Place) => places.includes(place) && (() => navigate(place.to));

  useShortcuts();
  useShortcut("ctrl k", search);
  useShortcut("?", () => setOpened({ what: "shortcuts" }));
  useShortcut("g h", visit(HOME));
  useShortcut("g d", visit(DEVICES));
  useShortcut("g a", visit(APPS));
  useShortcut("g l", visit(LOGS));
  useShortcut("g s", () => navigate(path.settings));
  useShortcut("e", administrator && (() => setOpened({ what: "enroll" })));
  useShortcut("n", administrator && (() => setOpened({ what: "change" })));
  useShortcut("f", () =>
    document.querySelector<HTMLElement>("search input, search button")?.focus()
  );

  const menu: MenuItem[] = [
    { label: "Settings", icon: <LuSettings aria-hidden />, action: path.settings },
    {
      label: "Help",
      icon: <LuCircleHelp aria-hidden />,
      action: () => setOpened({ what: "shortcuts" }),
    },
    { label: "Archived", icon: <LuBox aria-hidden />, action: path.archived },
    {
      label: "Sign Out",
      icon: <LuLogOut aria-hidden />,
      action: () => void signOut().catch(() => undefined),
      apart: true,
      danger: true,
    },
  ];
  const link = ({ to, name, icon }: Place): MenuItem => ({ label: name, icon, action: to });
  const phoneMenu = [...places.filter((place) => IN_PHONE_MENU.includes(place)).map(link), ...menu];
  const bottom = places.filter((place) => !IN_PHONE_MENU.includes(place)).concat(SETTINGS);

  return (
    <ShellContext value={setOpened}>
      <a
        href="#content"
        className="sr-only z-30 rounded-lg bg-surface px-4 py-2 focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Skip To Content
      </a>
      <div className="flex min-h-dvh">
        <Sidebar places={withThisPhone(places, bottom)} user={user} menu={menu} onSearch={search} />
        <div className="min-w-0 flex-1">
          <TopBar user={user} menu={phoneMenu} onSearch={search} />
          <main
            id="content"
            tabIndex={-1}
            className="mx-auto max-w-384 px-4 pt-3 pb-24 outline-none md:px-8 md:pt-6 md:pb-10"
          >
            <StaleData />
            <FailingJobs administrator={administrator} />
            <Outlet />
          </main>
        </div>
      </div>
      <BottomBar places={withThisPhone(bottom, bottom)} />
      {opened?.what === "search" && <SearchDialog onClose={close} />}
      {opened?.what === "shortcuts" && <ShortcutsDialog onClose={close} />}
      {opened?.what === "enroll" && <EnrollDialog onClose={close} />}
      {opened?.what === "change" && (
        <ChangeDialog kind={opened.kind} deviceId={opened.deviceId} onClose={close} />
      )}
    </ShellContext>
  );
};
