# Requirements

## The product

Headquarter is an Intune-like operator console for a self-hosted lab. One authorized administrator should be able to see what is happening across phones, servers, computers and routers, rather than signing into each device to answer routine questions. Another person with an enrolled device should understand what the lab can see and be able to choose what it can change.

## Enroll and manage devices

- Host the administration service on the lab's main server. Enroll individual devices so their background components keep working without a management window open. The administrator can use the portal from a browser, phone or desktop; enrolling a device does not automatically give its user access to the entire portal.
- At a glance, show which devices are online, when offline devices were last seen, and meaningful current facts like local and VPN addresses or DNS configuration. For changing measurements such as memory, CPU, battery and disk use, show useful history where the device supports it. Be clear when something is unavailable, opted out, or just stale.
- Adapt data to the device. A laptop can show battery; a mains-powered desktop does not need a fake battery measurement. Phone lock status or the versions of home-lab apps are useful where obtainable. Do not collect call logs. Location is optional and off until explicitly enabled; the phone should still work without granting the location permission.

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

John reviewed the UI design and added these requirements. The design, its UI guide and the screenshots are in issue #10 (web) and #11 (Android); each requirement below has its own issue with acceptance criteria.

### Apps

- Every app has one access level: Public (anyone, signed in or not), Signed-In Users, Managers (Managers and Administrators), or Administrators. Each level includes the ones above it. New apps default to Signed-In Users. Hidden apps are hidden from API responses too, and every access level change is in the Activity log (#35).
- Signed out, Headquarter shows the Public apps and a Sign In button instead of only a sign-in form (#38).
- Administrators manage apps on Manage Apps: counts per access level, access level changed straight from the list, and a preview of the signed-out page (#39).
- Apps are added and edited in a dialog: name, address, icon (built-in library or an uploaded SVG or PNG), access level, health check path or off, open in new tab, delete with confirmation (#40).
- The Apps page is one grid with real icons (host39 brand kit icons for host39 apps, official icons for others, a letter tile otherwise), pinned apps first, no filters and no groups (#41). This replaces the README's "groups and categories".

### Device Pages and Navigation

- Network rows lead with the IP address, then the network kind (Local Network, WireGuard VPN, Tailscale VPN) and the interface name in a small pill (#42).
- The sidebar has no Device Types section; Help is only in the three-dot menu with Settings, Archived and Sign Out; `Shift ?` opens Keyboard Shortcuts everywhere (#43).

### Logs

- Agents collect logs where a source exists: the systemd journal, Docker and Podman containers, OpenWrt logread, and file paths an Administrator adds (wildcards allowed). Missing sources show as Not Installed. Each source has its own switch, retention and minimum level. Lines are sent in batches and buffered on the device during an outage. Collection follows the owner's sharing settings like any other device data (#36).
- A Logs screen shows a volume chart by level, filters, expandable lines, Live, and download, limited to what each person may see (#44). Each device has a Logs tab with its recent lines and log sources (#45).
- Apps can collect their own logs with their own retention; Settings has a default log retention and shows log storage; expired lines are deleted at least once a day (#46).

### Decisions (December 18, 2026)

- No per-person or per-group app visibility; the four access levels are the whole model. Clicking a tile opens the app's details (what it is, a description, Open and Open In New Tab), visible to everyone who can see the tile. The access level decides the extra information (health details, logs, the device it runs on) and who can manage the app (#35, #40, #41).
- Log storage has a configurable total size cap on top of day-based retention; when it is reached, the oldest lines are deleted first (#46, #22).
- A signed-out guest sees only the Public tiles; each higher level adds more tiles (#35, #38).

### Open Questions

- Logs carry personal data, so they need a consent field per source in the permission model (#21); device log buffers need a size cap to fit small routers (#18).
