import { hasRole, type UserResponse, type UserRole } from "@rsauth/contracts";
import { useQuery } from "@tanstack/react-query";
import { fetchMe } from "@web/auth/account";
import { getToken, subscribeToken } from "@web/auth/token";
import { useSyncExternalStore } from "react";

export type Session =
  | { status: "loading" }
  | { status: "signed-out" }
  | { status: "signed-in"; user: UserResponse }
  /** There is a token, but the server could not be asked about it. */
  | { status: "unreachable"; retry: () => void };

export function useToken(): string | null {
  return useSyncExternalStore(subscribeToken, getToken);
}

export function useSession(): Session {
  const token = useToken();
  const me = useQuery({ queryKey: ["me", token], queryFn: fetchMe, enabled: token !== null });
  if (token === null) return { status: "signed-out" };
  if (me.data) return { status: "signed-in", user: me.data };
  if (me.isError) return { status: "unreachable", retry: () => void me.refetch() };
  return { status: "loading" };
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
