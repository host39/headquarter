import { hasRole, type UserRole } from "@rsauth/contracts";
import { fetchSetup, signOut } from "@web/auth/account";
import { keepEmailDevice } from "@web/auth/email";
import { useSession, useToken, useUser } from "@web/auth/session";
import { Button } from "@web/components/Button/Button";
import { CenteredPage } from "@web/components/Layout/CenteredPage";
import { AppLoading } from "@web/components/Suspense/AppLoading";
import { AppPinsProvider } from "@web/features/app-pins/context";
import { SharedDataProvider } from "@web/hooks/data";
import { useFetch } from "@web/hooks/useFetch";
import NotFoundPage from "@web/routes/not-found/page";
import path from "@web/routes/path";
import { type FC, type ReactNode, useEffect } from "react";
import { Navigate, Outlet, useLocation } from "react-router-dom";

type RequireSessionProps = {
  /** Shown to signed-out visitors of the home page. */
  guest: ReactNode;
};

/** The screens behind it are for signed-in people. */
export const RequireSession: FC<RequireSessionProps> = ({ guest }) => {
  const session = useSession();
  const token = useToken();
  const email =
    session.status === "signed-in" && !session.user.pending ? session.user.email : undefined;
  const setup = useFetch(fetchSetup, { enabled: Boolean(email) });
  const emailEnabled = setup.data?.methods.includes("email");
  useEffect(() => {
    if (email && emailEnabled && token) void keepEmailDevice(email, token);
  }, [email, emailEnabled, token]);
  const { pathname, search } = useLocation();
  if (session.status === "loading") return <AppLoading />;
  if (session.status === "signed-out") {
    if (pathname === path.home) return guest;
    return <Navigate to={path.signIn} state={{ from: pathname + search }} replace />;
  }
  if (session.status === "unreachable") {
    return (
      <CenteredPage>
        <h1 className="page-heading">Headquarter Cannot Be Reached</h1>
        <Button className="mt-6" variant="primary" onClick={session.retry}>
          Try Again
        </Button>
      </CenteredPage>
    );
  }
  if (session.user.pending) {
    return (
      <CenteredPage>
        <h1 className="page-heading">Waiting For Approval</h1>
        <p className="mt-3 text-muted">An administrator has to approve this account first.</p>
        <Button className="mt-6" onClick={() => void signOut().catch(() => undefined)}>
          Sign Out
        </Button>
      </CenteredPage>
    );
  }
  if (!token) return null;
  return (
    <AppPinsProvider key={`${session.user.id}:${token}`} token={token} account={session.user.id}>
      <SharedDataProvider key={`${session.user.id}:${session.user.role}`} user={session.user}>
        <Outlet />
      </SharedDataProvider>
    </AppPinsProvider>
  );
};

/** The screens behind it are for this role and the ones above it. */
export const RequireRole: FC<{ least: UserRole }> = ({ least }) =>
  hasRole(useUser().role, least) ? <Outlet /> : <NotFoundPage />;
