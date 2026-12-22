import type { AppDto } from "@headquarter/contracts";
import { useQuery } from "@tanstack/react-query";
import { fetchAppConfiguration, fetchApps } from "@web/api/apps";
import { AppGrid, AppTile } from "@web/components/App/AppTile";
import { ButtonLink } from "@web/components/Button/Button";
import { BackLink } from "@web/components/Layout/PageHeader";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { Logo } from "@web/components/Shell/Logo";
import { Loaded } from "@web/components/Suspense/Loaded";
import path from "@web/routes/path";
import type { FC } from "react";

const PublicApps: FC<{ apps: AppDto[] }> = ({ apps }) => (
  <>
    <header className="flex h-16 items-center justify-between border-b border-line bg-surface px-4 md:px-8">
      <Logo />
      <ButtonLink to={path.signIn} variant="primary">
        Sign In
      </ButtonLink>
    </header>
    {apps.length > 0 && (
      <main className="mx-auto max-w-5xl px-4 py-8 md:py-12">
        <p className="text-[13px] text-muted">{window.location.hostname}</p>
        <h1 className="page-heading mb-5">Apps</h1>
        <AppGrid>
          {apps.map((app) => (
            <AppTile key={app.key} app={app} />
          ))}
        </AppGrid>
      </main>
    )}
  </>
);

/** What visitors see before they sign in. The hub only sends them the Public apps. */
export const SignedOutPage: FC = () => {
  const apps = useQuery({ queryKey: ["apps", "guest"], queryFn: fetchApps });
  return (
    <>
      <PageTitle />
      <PublicApps apps={apps.data ?? []} />
      {!apps.data && <Loaded of={apps}>{null}</Loaded>}
    </>
  );
};

/** The same page for administrators, from the apps file. */
export const SignedOutPreview: FC = () => {
  const configuration = useQuery({
    queryKey: ["apps", "configuration"],
    queryFn: fetchAppConfiguration,
  });
  const apps = configuration.data?.apps.filter(({ details }) => details?.access === "public");
  return (
    <>
      <PageTitle page="Signed-Out Page" />
      <BackLink to={path.appConfiguration} name="App Configuration" />
      <Loaded of={configuration}>
        <div inert className="mt-3 min-h-96 overflow-hidden rounded-xl border border-line">
          <PublicApps apps={apps ?? []} />
        </div>
      </Loaded>
    </>
  );
};
