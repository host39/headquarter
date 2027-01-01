import type { AppDto } from "@headquarter/contracts";
import { AppIcon } from "@web/components/App/AppIcon";
import { AppStatusDot, AppStatusPill } from "@web/components/App/AppStatus";
import { hostOf } from "@web/lib/text";
import type { FC, ReactNode } from "react";

type AppTileProps = {
  app: AppDto;
  publicIcon?: boolean;
  /** Shows the app's details. Without it the tile opens the app. */
  onOpen?: () => void;
  /** In the corner, such as the pin. */
  corner?: ReactNode;
};

/** How a link to the app opens, by its configuration. */
export const appLink = ({ address, newTab }: Pick<AppDto, "address" | "newTab">) => ({
  href: address,
  rel: "noreferrer",
  target: newTab ? "_blank" : undefined,
});

/** An app in the grid; on a phone only its icon and its name. */
export const AppTile: FC<AppTileProps> = ({ app, publicIcon, onOpen, corner }) => {
  const content = (
    <>
      <span className="relative">
        <AppIcon app={app} publicIcon={publicIcon} className="size-14 md:size-16" />
        {app.status && (
          <AppStatusDot
            status={app.status}
            className="absolute -right-0.5 -bottom-0.5 size-3.5 border-2 border-surface"
          />
        )}
      </span>
      <span className="w-full text-xs font-medium break-words md:font-heading md:text-base md:font-semibold">
        {app.name}
      </span>
      <span className="hidden w-full truncate text-[13px] text-muted md:-mt-2 md:block">
        {hostOf(app.address)}
      </span>
    </>
  );
  const classes =
    "flex h-full w-full flex-col items-center gap-2 rounded-xl px-1 py-2 text-center md:gap-3.5 md:px-3 md:pt-7.5 md:pb-4.5";
  return (
    <li className="group relative rounded-xl border-line md:border md:bg-surface md:hover:border-control">
      {onOpen ? (
        <button type="button" data-row className={classes} onClick={onOpen}>
          {content}
        </button>
      ) : (
        <a data-row className={classes} {...appLink(app)}>
          {content}
        </a>
      )}
      {app.status && app.status !== "up" && (
        <span className="pointer-events-none absolute top-2.5 left-2.5 hidden md:block">
          <AppStatusPill status={app.status} />
        </span>
      )}
      {corner && <span className="absolute top-2 right-2 hidden md:block">{corner}</span>}
    </li>
  );
};

export const AppGrid: FC<{ children: ReactNode }> = ({ children }) => (
  <ul className="grid grid-cols-4 gap-x-2 gap-y-4 md:grid-cols-[repeat(auto-fill,minmax(9.5rem,1fr))] md:gap-4">
    {children}
  </ul>
);
