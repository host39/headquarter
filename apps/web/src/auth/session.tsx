import { hasRole, type UserResponse, type UserRole } from "@rsauth/contracts";
import { fetchMe } from "@web/auth/account";
import { getToken, subscribeToken } from "@web/auth/token";
import { RefreshScope } from "@web/hooks/RefreshScope";
import { useFetch } from "@web/hooks/useFetch";
import { createContext, type ReactNode, useContext, useSyncExternalStore } from "react";

export type Session =
  | { status: "loading" }
  | { status: "signed-out" }
  | { status: "signed-in"; user: UserResponse }
  /** There is a token, but the server could not be asked about it. */
  | { status: "unreachable"; retry: () => void };

export function useToken(): string | null {
  return useSyncExternalStore(subscribeToken, getToken);
}

const SessionContext = createContext<Session>({ status: "loading" });

export function SessionScope({ children }: { children: ReactNode }) {
  const token = useToken();
  return (
    <RefreshScope key={token ?? ""} token={token}>
      <SessionProvider signedIn={token !== null}>{children}</SessionProvider>
    </RefreshScope>
  );
}

function SessionProvider({ signedIn, children }: { signedIn: boolean; children: ReactNode }) {
  const session = useLoadSession(signedIn);
  return <SessionContext value={session}>{children}</SessionContext>;
}

function useLoadSession(signedIn: boolean): Session {
  const me = useFetch(fetchMe, { topic: "me", enabled: signedIn });
  if (!signedIn) return { status: "signed-out" };
  if (me.data) return { status: "signed-in", user: me.data };
  if (me.isError) return { status: "unreachable", retry: () => void me.reload() };
  return { status: "loading" };
}

export function useSession(): Session {
  return useContext(SessionContext);
}

/** The signed-in person, for screens inside the shell. */
export function useUser(): UserResponse {
  const session = useSession();
  if (session.status !== "signed-in") throw new Error("This screen needs a signed-in person.");
  return session.user;
}

/** For the screen only: the server checks every request. */
export function isAdministrator(user: UserResponse): boolean {
  return hasRole(user.role, "administrator");
}

/** The name a role goes by. */
export const ROLES: Record<UserRole, string> = {
  administrator: "Administrator",
  manager: "Manager",
  user: "User",
};
