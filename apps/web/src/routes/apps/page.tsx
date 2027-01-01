import { isAdministrator, useUser } from "@web/auth/session";
import { AppDialog } from "@web/components/App/AppDialogs";
import { AppGrid, AppTile } from "@web/components/App/AppTile";
import { ButtonLink } from "@web/components/Button/Button";
import { PageHeader } from "@web/components/Layout/PageHeader";
import { Loaded } from "@web/components/Suspense/Loaded";
import { usePin, usePinnedApps } from "@web/features/app-pins/context";
import { PinNotice } from "@web/features/app-pins/PinNotice";
import { useQueryState } from "@web/hooks/useQueryState";
import { useRowKeys } from "@web/lib/shortcuts";
import { count } from "@web/lib/text";
import path from "@web/routes/path";
import type { FC } from "react";
import { LuSettings, LuStar } from "react-icons/lu";

/** Pinned apps come first; the hub keeps the order of the apps file. */
const AppsPage: FC = () => {
  const administrator = isAdministrator(useUser());
  const apps = usePinnedApps();
  const pin = usePin();
  const { get, set } = useQueryState();
  useRowKeys();
  const sorted = (apps.data ?? []).toSorted((a, b) => Number(b.pinned) - Number(a.pinned));
  const opened = sorted.find(({ key }) => key === get("app"));
  return (
    <>
      <PageHeader
        title="Apps"
        note={apps.data && `${count(sorted.length, "App")} Available To You`}
        actions={
          administrator && (
            <ButtonLink to={path.appConfiguration}>
              <LuSettings aria-hidden />
              App Configuration
            </ButtonLink>
          )
        }
      />
      <div className="empty:hidden mb-3">
        <PinNotice />
      </div>
      <Loaded of={apps} empty={sorted.length === 0 && "No Apps Yet"}>
        <AppGrid>
          {sorted.map((app) => (
            <AppTile
              key={app.key}
              app={app}
              onOpen={() => set({ app: app.key })}
              corner={
                <button
                  type="button"
                  aria-label={app.pinned ? `Unpin ${app.name}` : `Pin ${app.name}`}
                  disabled={pin.disabled}
                  aria-pressed={app.pinned}
                  onClick={() => pin.change(app.key, !app.pinned)}
                  className="icon-button"
                >
                  <LuStar
                    aria-hidden
                    className={app.pinned ? "fill-accent text-accent" : "text-muted"}
                  />
                </button>
              }
            />
          ))}
        </AppGrid>
      </Loaded>
      {opened && <AppDialog app={opened} onClose={() => set({ app: "" })} />}
    </>
  );
};

export default AppsPage;
