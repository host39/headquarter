import "@web/assets/styles/main.css";
import { loadSample, switchView } from "@web/api/demo";
import { PageTitle } from "@web/components/Layout/PageTitle";
import type { Snapshot } from "@web/model";
import { PortalProvider } from "@web/portal";
import { Apps, ManageApps, PublicApps } from "@web/routes/apps/page";
import { DevicePage } from "@web/routes/devices/detail";
import { Devices } from "@web/routes/devices/page";
import Home from "@web/routes/home/page";
import { Logs } from "@web/routes/logs/page";
import NotFoundPage from "@web/routes/not-found/page";
import { Activity, Archived, Phone, Settings } from "@web/routes/settings/page";
import { Brand, Shell, Shortcuts } from "@web/shell";
import { useEffect, useState } from "react";
import { Route, Routes } from "react-router-dom";

function Public({ data }: { data: Extract<Snapshot, { view: "public" }> }) {
  const [help, setHelp] = useState(false);
  useEffect(() => {
    function listener(event: KeyboardEvent) {
      if (event.key === "?" && event.shiftKey) setHelp(true);
    }
    window.addEventListener("keydown", listener);
    return () => window.removeEventListener("keydown", listener);
  }, []);
  return (
    <>
      <PageTitle page="Apps" />
      <header className="between public-header">
        <Brand />
        <span className="sample">Sample data</span>
        <button type="button" className="btn primary" onClick={() => switchView("start")}>
          Sign In
        </button>
      </header>
      <PublicApps apps={data.apps} />
      {help && <Shortcuts onClose={() => setHelp(false)} signedOut />}
    </>
  );
}
const loading = loadSample();
export function AppRouter() {
  const [data, setData] = useState<Snapshot>();
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    loading.then(setData).catch(() => setFailed(true));
  }, []);
  if (failed)
    return (
      <section className="panel empty">
        <Brand />
        <p>Sample data unavailable. Start the Headquarter preview server.</p>
        <button type="button" className="btn" onClick={() => window.location.reload()}>
          Retry
        </button>
      </section>
    );
  if (!data) return <div className="empty muted">Loading Headquarter…</div>;
  if (data.view === "public") return <Public data={data} />;
  return (
    <PortalProvider data={data}>
      <Shell>
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/devices" element={<Devices />} />
          <Route path="/devices/:id/:tab?" element={<DevicePage />} />
          <Route path="/apps" element={<Apps />} />
          <Route path="/apps/manage" element={<ManageApps />} />
          <Route path="/activity" element={<Activity />} />
          <Route path="/logs" element={<Logs />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="/phone" element={<Phone />} />
          <Route path="/archived" element={<Archived />} />
          <Route path="*" element={<NotFoundPage />} />
        </Routes>
      </Shell>
    </PortalProvider>
  );
}
