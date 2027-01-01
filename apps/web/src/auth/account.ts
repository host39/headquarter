// Sign-in with rsauth. Passwords go through OPAQUE, so the server never sees one.

import {
  authRoutes,
  bindToServer,
  enrollmentBodySchema,
  mfaChallengeBodySchema,
  newPasswordSchema,
  opaqueEnrollStartBodySchema,
  opaqueLoginStartBodySchema,
  opaquePasswordStartBodySchema,
  opaqueRegisterStartBodySchema,
  sessionListBodySchema,
  setupStatusBodySchema,
  signInBodySchema,
  type UserRole,
  userBodySchema,
  userListBodySchema,
} from "@rsauth/contracts";
import { apiFetch, send } from "@web/api/client";
import { deviceToken, keepDeviceToken, setToken } from "@web/auth/token";
import { log } from "@web/logging";

const post = (json: unknown) => ({ method: "POST" as const, json });
const route = (path: string) => `/api${path}`;

/** A sign-in that still needs a code from an authenticator app, or a recovery code. */
export type Challenge = { challenge: string };

export async function fetchSetup(signal?: AbortSignal) {
  return (await apiFetch(route(authRoutes.setup), setupStatusBodySchema, { signal })).data;
}

export async function fetchMe(signal?: AbortSignal) {
  return (await apiFetch(route(authRoutes.me), userBodySchema, { signal })).data;
}

/** Loaded with the first password: it is large, and most visits have a session already. */
async function loadOpaque() {
  const opaque = await import("@serenity-kit/opaque");
  await opaque.ready;
  return opaque;
}

/** Ties a password sign-in to this address, so that no other server can pass it on. */
function proveHere(sessionKey: string): Promise<string> {
  return bindToServer(window.location.origin, sessionKey);
}

/** Only this side can check a new password: the server never sees it. */
function checkPassword(password: string): void {
  const checked = newPasswordSchema.safeParse(password);
  if (!checked.success) throw new Error(checked.error.issues[0]?.message ?? "Choose another one.");
}

/** Signs in, or answers with the challenge of the second step. */
export async function signIn(username: string, password: string): Promise<Challenge | null> {
  const opaque = await loadOpaque();
  const { clientLoginState, startLoginRequest } = opaque.client.startLogin({ password });
  const started = await apiFetch(
    route(authRoutes.opaqueLoginStart),
    opaqueLoginStartBodySchema,
    post({ username, credentialRequest: startLoginRequest, device: deviceToken(username) })
  );
  const loginResponse = started.data.credentialResponse;
  const login = opaque.client.finishLogin({ clientLoginState, loginResponse, password });
  if (!login) throw new Error("The username or the password is wrong.");
  const response = await send(
    route(authRoutes.opaqueLoginFinish),
    post({
      login: started.data.login,
      credentialFinalization: login.finishLoginRequest,
      serverProof: await proveHere(login.sessionKey),
    })
  );
  const body: unknown = await response.json();
  if (response.status === 202) {
    const { data } = mfaChallengeBodySchema.parse(body);
    keepDeviceToken(username, data.device);
    if (data.status !== "mfa_required") {
      throw new Error("This account must set up two-factor sign-in, which this app cannot do yet.");
    }
    return { challenge: data.challenge };
  }
  const { data } = signInBodySchema.parse(body);
  keepDeviceToken(username, data.device);
  setToken(data.token);
  // The server's sign-in secret was replaced: the same password is registered again under the
  // new one. Signing in worked either way.
  if (data.rekey) {
    await rekey(data.rekey, password).catch(() => log("warn", "web.auth.rekey.failed"));
  }
  return null;
}

export async function verifyCode(challenge: string, code: string): Promise<void> {
  const options = post({ challenge, code });
  setToken((await apiFetch(route(authRoutes.mfaVerify), signInBodySchema, options)).data.token);
}

async function rekey(grant: string, password: string): Promise<void> {
  const opaque = await loadOpaque();
  const { clientRegistrationState, registrationRequest } = opaque.client.startRegistration({
    password,
  });
  const { data } = await apiFetch(
    route(authRoutes.opaqueRekeyStart),
    opaqueRegisterStartBodySchema,
    post({ rekey: grant, registrationRequest })
  );
  const { registrationRecord } = opaque.client.finishRegistration({
    clientRegistrationState,
    registrationResponse: data.registrationResponse,
    password,
  });
  const { registration } = data;
  await send(route(authRoutes.opaqueRekeyFinish), post({ registration, registrationRecord }));
}

export type NewAccount = {
  username: string;
  displayName: string;
  password: string;
  /** For the first account, which becomes the administrator. */
  setupToken?: string;
};

export async function register({
  username,
  displayName,
  password,
  setupToken,
}: NewAccount): Promise<void> {
  checkPassword(password);
  const opaque = await loadOpaque();
  const { clientRegistrationState, registrationRequest } = opaque.client.startRegistration({
    password,
  });
  const { data } = await apiFetch(
    route(authRoutes.opaqueRegisterStart),
    opaqueRegisterStartBodySchema,
    post({ username, registrationRequest })
  );
  const { registrationRecord } = opaque.client.finishRegistration({
    clientRegistrationState,
    registrationResponse: data.registrationResponse,
    password,
  });
  const finish = {
    registration: data.registration,
    displayName,
    setupToken,
    registrationRecord,
  };
  const signedIn = await apiFetch(
    route(authRoutes.opaqueRegisterFinish),
    signInBodySchema,
    post(finish)
  );
  setToken(signedIn.data.token);
}

/** Sets the password of an invited account, or of one that was reset. Answers its name. */
export async function enroll(enrollment: string, password: string): Promise<string> {
  checkPassword(password);
  const opaque = await loadOpaque();
  const { clientRegistrationState, registrationRequest } = opaque.client.startRegistration({
    password,
  });
  const { data } = await apiFetch(
    route(authRoutes.opaqueEnrollStart),
    opaqueEnrollStartBodySchema,
    post({ enrollment, registrationRequest })
  );
  const { registrationRecord } = opaque.client.finishRegistration({
    clientRegistrationState,
    registrationResponse: data.registrationResponse,
    password,
  });
  const { registration } = data;
  await send(route(authRoutes.opaqueEnrollFinish), post({ registration, registrationRecord }));
  return data.username;
}

export async function changePassword(
  username: string,
  password: string,
  newPassword: string
): Promise<void> {
  checkPassword(newPassword);
  const opaque = await loadOpaque();
  const { clientLoginState, startLoginRequest } = opaque.client.startLogin({ password });
  const { clientRegistrationState, registrationRequest } = opaque.client.startRegistration({
    password: newPassword,
  });
  const { data } = await apiFetch(
    route(authRoutes.opaquePasswordStart),
    opaquePasswordStartBodySchema,
    post({
      credentialRequest: startLoginRequest,
      registrationRequest,
      device: deviceToken(username),
    })
  );
  const loginResponse = data.credentialResponse;
  const login = opaque.client.finishLogin({ clientLoginState, loginResponse, password });
  if (!login) throw new Error("The current password is wrong.");
  const { registrationRecord } = opaque.client.finishRegistration({
    clientRegistrationState,
    registrationResponse: data.registrationResponse,
    password: newPassword,
  });
  const finish = {
    change: data.change,
    credentialFinalization: login.finishLoginRequest,
    serverProof: await proveHere(login.sessionKey),
    registrationRecord,
  };
  await send(route(authRoutes.opaquePasswordFinish), post(finish));
}

export async function signOut(): Promise<void> {
  try {
    await send(route(authRoutes.logout), { method: "POST" });
  } finally {
    setToken(null);
  }
}

export async function changeName(displayName: string): Promise<void> {
  await send(route(authRoutes.me), { method: "PATCH", json: { displayName } });
}

export async function fetchSessions(signal?: AbortSignal) {
  return (await apiFetch(route(authRoutes.sessions), sessionListBodySchema, { signal })).items;
}

export async function endSession(id: string): Promise<void> {
  await send(route(authRoutes.session(id)), { method: "DELETE" });
}

// Accounts, for administrators.

export async function fetchPeople(signal?: AbortSignal) {
  return (await apiFetch(`${route(authRoutes.users)}?limit=100`, userListBodySchema, { signal }))
    .items;
}

/** Creates an account and answers the token of the link that sets its password. */
export async function invite(
  username: string,
  displayName: string,
  role: UserRole
): Promise<string> {
  const json = { username, displayName, role };
  const { data } = await apiFetch(route(authRoutes.inviteUser), enrollmentBodySchema, post(json));
  return data.enrollment;
}

/** Ends the account's password and sessions, and answers the token of a link for a new one. */
export async function resetPassword(id: string): Promise<string> {
  const options = { method: "POST" as const };
  const path = route(authRoutes.enrollUser(id));
  return (await apiFetch(path, enrollmentBodySchema, options)).data.enrollment;
}

export async function approve(id: string): Promise<void> {
  await send(route(authRoutes.approveUser(id)), { method: "POST" });
}

export async function changePerson(
  id: string,
  json: { role?: UserRole; disabled?: boolean }
): Promise<void> {
  await send(route(authRoutes.user(id)), { method: "PATCH", json });
}

export async function deletePerson(id: string): Promise<void> {
  await send(route(authRoutes.user(id)), { method: "DELETE" });
}
