const path = {
  home: "/",
  devices: "/devices",
  device: "/devices/:id",
  deviceTab: "/devices/:id/:tab",
  archived: "/archived",
  apps: "/apps",
  appConfiguration: "/apps/configuration",
  signedOutPreview: "/apps/signed-out",
  alerts: "/alerts",
  activity: "/activity",
  logs: "/logs",
  settings: "/settings",
  settingsSection: "/settings/:section",
  signIn: "/sign-in",
  emailSignIn: "/sign-in/email",
  recoverPassword: "/recover-password",
  enroll: "/enroll",
  enrollPhone: "/enroll-phone",
  notFound: "*",
};

export const devicePath = (id: string, tab?: string) =>
  `${path.devices}/${id}${tab ? `/${tab}` : ""}`;

export default path;
