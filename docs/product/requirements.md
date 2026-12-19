# Requirements

## The product

Headquarter is an Intune-like operator console for a self-hosted lab. One authorized administrator should be able to see what is happening across phones, servers, computers and routers, rather than signing into each device to answer routine questions. Another person with an enrolled device should understand what the lab can see and be able to choose what it can change.

## Enroll and manage devices

- Host the administration service on the lab's main server. Enroll individual devices so their background components keep working without a management window open. The administrator can use the portal from a browser, phone or desktop; enrolling a device does not automatically give its user access to the entire portal.
- At a glance, show which devices are online, when offline devices were last seen, and meaningful current facts like local and VPN addresses or DNS configuration. For changing measurements such as memory, CPU, battery and disk use, show useful history where the device supports it. Be clear when something is unavailable, opted out, or just stale.
- Adapt data to the device. A laptop can show battery; a mains-powered desktop does not need a fake battery measurement. Phone lock status or the versions of homelab apps are useful where obtainable. Do not collect call logs. Location is optional and off until explicitly enabled; the phone should still work without granting the location permission.

### Additional project details

- Central portal/API on the main server (C02 in the example), accessible via web, phone and desktop; containerizing the portal is optional. Access is limited to authorized users. Separate the human-facing portal from background components that read and, where allowed, change device configuration. Decide whether Android needs separate system/admin APKs or one role-aware APK.
- Gather applicable battery percentage, CPU, RAM and disk use, DNS configuration, IPs inside and outside the VPN, phone lock status, and, where available, installed host39 app versions or update status. Pick useful readable/writable fields per platform. Exclude call logs. Location can be useful for a lost phone but is off by default; do not request the permission unless enabled. DNS reporting is on by default but can be turned off. Every field needs an intuitive individual control.

## Consent and routine changes

- Give the device owner control over each category of data and where it goes. DNS reporting starts on but is opt-out. Make read-only enrollment a real option, with permissions to view and to change kept separate. Choosing to report DNS does not grant permission to change DNS.
- An authorized admin can apply a supported change such as DNS or a static route on an OpenWrt router and tell whether it took effect. Unsupported or unapproved actions should not appear to succeed. Let the owner configure reporting frequency without having to sacrifice battery or everyday performance.
- Make relevant portal information available to the lab assistant and consider administratively permitted actions in that same surface. Device monitoring and settings must still work without an AI service.

### Additional project details

- Keep read and write permissions separate. Allow read-only enrollment and supported device-management privileges only where authorized and necessary. Let devices configure the self-hosted destination and reporting cadence (e.g. 15 or 60 minutes were examples). Secure communications and verify low battery impact. Compare push and central polling; the meeting did not choose one.
- Portal: show online/last-seen state, current addresses and settings, time series for relevant metrics such as RAM use, and approved remote changes such as OpenWrt DNS and static routes/host entries. Do not imply that all metrics need historical storage.

## Rollout and success

### Additional project details

- Start with Android, Linux and OpenWrt system components. Test them before extending to macOS, Windows, iOS and possibly other router OSes such as TP-Link where third-party installs are supported. Include the main x86 server. The system component does not need AI; expose central administration data and applicable actions via MCP for use from Copilot.
- Target roughly 8 or 16 MB flash and 128 MB RAM, alongside a VPN such as WireGuard without degrading routing. Use the lightest appropriate implementation; Rust is not mandatory on routers.
- Resolve the shared device component before starting either project, even if Headquarter starts first. Options: separate Headquarter component for monitoring-only users and ZTNET component supporting both; Headquarter hosts the common capability; or a third shared component. A single install for both was the favored direction, not final. Evaluate end-device setup as well as router footprint.

Start with Android, Linux and OpenWrt, then expand once the enrollment, telemetry and permission experience works. Small routers must continue doing their main job while Headquarter and a VPN are running. Decide with ZTNET before either starts whether users needing both can install and maintain one component. A good first demonstration is a phone that shares battery but not location, a Linux host with useful history, and an OpenWrt router on which an approved change is visible without slowing the network.

## UI Design Review (December 16, 2026)

John reviewed the UI design and added these requirements. The signed-off design (December 19, 2026), its UI guide and the screenshots are in issue #10 (web) and #11 (Android); each requirement below has its own issue with acceptance criteria.

### UI Rules

- Title case for every label, button, heading and tab. App names always start with a capital letter. "Homelab" is one word.
- A dense desktop layout. Create flows open as pop-ups, not separate pages.
- Settings, Help and Archived are only in the three-dot menu next to the person's name.
- Ask AI is a tab inside Search. Filters are one-line chips with an AI button at the end; everything works without AI.
- No hint text on the screens; `Shift ?` opens Keyboard Shortcuts.

### Apps

- Apps are defined in a config file given to the hub (for example `/etc/headquarter/apps.yaml`), not in the UI. The UI has no Add App, Edit App, Upload Icon or Delete App (#39).
- Every app has one access level, set in the config file: Public (anyone, signed in or not), Signed-In Users, Managers (Managers and Administrators), or Administrators. Each level includes the ones above it. An app with no level is Signed-In Users. Hidden apps are hidden from API responses too (#35).
- Signed out, Headquarter shows a header, a Sign In button and a grid of the Public apps only (#38).
- Administrators see App Configuration: every app with its access level, health check, status and log retention, counts per access level, the config file path, when it was loaded and any errors. If the file has an error, Headquarter keeps the last good app list and shows the error with its line. A Preview Signed-Out Page button shows what a guest sees (#39).
- App Details is a read-only pop-up and never shows the raw config text. An app's icon is a key naming a built-in icon or a path to an SVG or PNG file (#40).
- The Apps page is one grid with real icons (host39 brand kit icons for host39 apps, official icons for others, a letter tile otherwise), pinned apps first with a star, no filters and no groups (#41). This replaces the README's "groups and categories".

### Device Pages and Navigation

- Network rows lead with the IP address, then the network kind (Local Network, WireGuard VPN, Tailscale VPN) and the interface name in a small pill (#42).
- The sidebar has no Device Types section; Help is only in the three-dot menu with Settings, Archived and Sign Out; `Shift ?` opens Keyboard Shortcuts everywhere (#43).

### Logs

- Agents collect logs where a source exists: the systemd journal, Docker and Podman containers, OpenWrt logread, and file paths an Administrator adds (wildcards allowed). Missing sources show as Not Installed. Each source has its own switch, retention and minimum level. Lines are sent in batches and buffered on the device during an outage. Collection follows the owner's sharing settings like any other device data (#36).
- A Logs screen shows a volume chart by level, filters, expandable lines, Live, and download, limited to what each person may see (#44). Each device has a Logs tab with its recent lines and log sources (#45).
- Apps can collect their own logs with their own retention (`keep_days`), set in the apps config file; Settings has a default log retention and shows log storage; expired lines are deleted at least once a day (#46). Log storage is the optional VictoriaLogs service; metrics stay in PostgreSQL ([ADR-011](../adr/011-metric-and-log-storage.md)).
- An Administrator who opens an app's details sees where it runs (device, Docker or Podman container, state, restarts) and that container's logs, recent or live, to debug from Headquarter without signing in to the host. The hub links an app to its configured container, else to containers whose `headquarter.app` label names it; names are never matched. Containers that match no app are listed for Administrators only and never become tiles on their own (#99).

### Decisions (December 18, 2026)

- No per-person or per-group app visibility; the four access levels are the whole model. Clicking a tile opens the app's details (what it is, a description, Open and Open In New Tab), visible to everyone who can see the tile. The access level decides the extra information (health details, logs, the device it runs on). Since apps now come from the config file (December 19), nobody manages apps in the UI (#35, #40, #41).
- Log storage has a configurable total size cap on top of day-based retention; when it is reached, the oldest lines are deleted first (#46, #22).
- A signed-out guest sees only the Public tiles; each higher level adds more tiles (#35, #38).

### Decisions (December 19, 2026)

- Installing ZTNET also makes the Headquarter connection, optionally: ZTNET's setup installs the released Headquarter agent beside its network component when the person turns it on ([ADR-006](../adr/006-shared-device-component-with-ztnet.md), #5).
- The agent ZTNET installs collects system logs as well as application logs: the systemd journal (`journalctl`) on Linux, `logread` on OpenWrt, container logs and added file paths, under the same consent as a Headquarter-only install (#36, host39/ztnet#27, host39/ztnet#28).

### Open Questions

- The signed-off design (December 19) still lists per-person or per-group app visibility as open, though John decided on December 18 that the four levels are the whole model. The December 18 decision stands until John says otherwise (#35).
- The signed-off Settings screen shows log storage used but not the total size cap decided on December 18. The cap stands; Settings shows it next to the storage used (#46).
- Whether anything about apps stays editable in the UI (#39).
- Whether device log sources move to a config file like apps, or stay on the device Logs tab (#36, #45).

- Logs carry personal data, so they need a consent field per source in the permission model (#21); device log buffers need a size cap to fit small routers (#18).
