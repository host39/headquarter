import "@web/assets/styles/main.css";
import { hasRole } from "@rsauth/contracts";
import { useUser } from "@web/auth/session";
import { RequireRole, RequireSession } from "@web/components/Shell/RequireSession";
import { Shell } from "@web/components/Shell/Shell";
import ActivityPage from "@web/routes/activity/page";
import AlertsPage from "@web/routes/alerts/page";
import AppConfigurationPage from "@web/routes/apps/configuration";
import AppsPage from "@web/routes/apps/page";
import ArchivedPage from "@web/routes/archived/page";
import DevicePage from "@web/routes/device/page";
import DevicesPage from "@web/routes/devices/page";
import MailSignInPage from "@web/routes/email/page";
import EnrollPage from "@web/routes/enroll/page";
import EnrollPhonePage from "@web/routes/enroll-phone/page";
import HomePage from "@web/routes/home/page";
import LogsPage from "@web/routes/logs/page";
import NotFoundPage from "@web/routes/not-found/page";
import path from "@web/routes/path";
import SettingsPage from "@web/routes/settings/page";
import SignInPage from "@web/routes/sign-in/page";
import { SignedOutPage, SignedOutPreview } from "@web/routes/signed-out/page";
import { Navigate, Route, Routes } from "react-router-dom";

/** People with the User role start with their apps. */
const Start = () =>
  hasRole(useUser().role, "manager") ? <HomePage /> : <Navigate to={path.apps} replace />;

export function AppRouter() {
  return (
    <Routes>
      <Route path={path.signIn} element={<SignInPage />} />
      <Route path={path.emailSignIn} element={<MailSignInPage key="email" kind="signIn" />} />
      <Route
        path={path.recoverPassword}
        element={<MailSignInPage key="recovery" kind="recovery" />}
      />
      <Route path={path.enroll} element={<EnrollPage />} />
      <Route path={path.enrollPhone} element={<EnrollPhonePage />} />
      <Route element={<RequireSession guest={<SignedOutPage />} />}>
        <Route element={<Shell />}>
          <Route path={path.home} element={<Start />} />
          <Route path={path.devices} element={<DevicesPage />} />
          <Route path={path.device} element={<DevicePage />} />
          <Route path={path.deviceTab} element={<DevicePage />} />
          <Route path={path.archived} element={<ArchivedPage />} />
          <Route path={path.apps} element={<AppsPage />} />
          <Route path={path.alerts} element={<AlertsPage />} />
          <Route path={path.settings} element={<SettingsPage />} />
          <Route path={path.settingsSection} element={<SettingsPage />} />
          <Route element={<RequireRole least="manager" />}>
            <Route path={path.activity} element={<ActivityPage />} />
            <Route path={path.logs} element={<LogsPage />} />
          </Route>
          <Route element={<RequireRole least="administrator" />}>
            <Route path={path.appConfiguration} element={<AppConfigurationPage />} />
            <Route path={path.signedOutPreview} element={<SignedOutPreview />} />
          </Route>
          <Route path={path.notFound} element={<NotFoundPage />} />
        </Route>
      </Route>
    </Routes>
  );
}
