# Features

## Scope and Shared Rules

Headquarter is a self-hosted hub for devices, homelab apps, logs, alerts and approved device changes. It runs without AI, ZTNET, Palladium, Proton Pack or VictoriaLogs. Browser access includes the Android portal and Safari on iOS. Device agents are available for Linux, OpenWrt, Android, Windows and macOS; an iOS agent is outside scope.

| Actor | Device access | App access |
| --- | --- | --- |
| Guest | None | Public |
| User | Own devices, their shared values, policy and own Activity entries | Also Signed-In Users |
| Manager | Also other devices' list, owner, online status and last seen | Also Managers |
| Administrator | All devices and shared values, administrative operations subject to device and owner policy | All, including Administrator app configuration and diagnostics |

An enrolled device has one account owner until its account is deleted. A deleted account leaves its devices in the hub without an owner until an administrator reassigns them. Owning a device does not grant the Administrator role. Device policy is the local ceiling, owner policy is configured on the hub, and their intersection determines collection and change permissions. Operational identity, platform/version, last contact and capability metadata are always shared. Call logs, contacts, browsing history, screen and clipboard contents, and network traffic history are outside hub collection.

## Feature Index

| ID | Outcome | Status |
| --- | --- | --- |
| [F-001](#f-001-sign-in-and-end-sessions) | Sign in and end sessions | Supported |
| [F-002](#f-002-use-the-portal-on-a-small-screen-or-as-an-installed-web-app) | Use the portal on a small screen or as an installed web app | Supported |
| [F-003](#f-003-enroll-and-approve-a-device) | Enroll and approve a device | Supported |
| [F-004](#f-004-reject-revoke-archive-delete-or-replace-devices) | Reject, revoke, archive, delete or replace devices | Supported |
| [F-005](#f-005-keep-authenticated-reporting-through-outages-and-rotation) | Keep authenticated reporting through outages and rotation | Supported |
| [F-006](#f-006-control-each-field-and-remove-prior-data) | Control each field and remove prior data | Supported |
| [F-007](#f-007-inspect-current-stale-and-unsupported-data) | Inspect current, stale and unsupported data | Supported |
| [F-008](#f-008-view-and-retain-numeric-history) | View and retain numeric history | Supported |
| [F-009](#f-009-apply-supported-changes-with-separate-approval) | Apply supported changes with separate approval | Supported |
| [F-010](#f-010-enforce-read-only-at-both-ends) | Enforce Read Only at both ends | Supported |
| [F-011](#f-011-inspect-ownership-scoped-activity) | Inspect ownership-scoped Activity | Supported |
| [F-012](#f-012-report-and-install-signed-agent-releases) | Report and install signed agent releases | Supported |
| [F-013](#f-013-opt-in-to-android-location) | Opt in to Android location | Required |
| [F-014](#f-014-perform-container-lifecycle-operations) | Perform container lifecycle operations | Required |
| [F-015](#f-015-publish-apps-by-visibility-from-configuration) | Publish apps by visibility from configuration | Supported |
| [F-016](#f-016-check-app-health) | Check app health | Supported |
| [F-017](#f-017-pin-frequently-used-apps) | Pin frequently used apps | Supported |
| [F-018](#f-018-link-apps-to-containers) | Link apps to containers | Supported |
| [F-019](#f-019-collect-logs-with-source-level-consent-and-bounded-storage) | Collect logs with source-level consent and bounded storage | Supported |
| [F-020](#f-020-search-and-follow-permitted-logs) | Search and follow permitted logs | Supported |
| [F-021](#f-021-detect-reported-outages-and-threshold-breaches) | Detect reported outages and threshold breaches | Supported |
| [F-022](#f-022-override-alert-rules-and-suppress-or-deliver-notices) | Override alert rules and suppress or deliver notices | Supported |
| [F-023](#f-023-report-ztnet-state-without-making-it-mandatory) | Report ZTNET state without making it mandatory | Supported |
| [F-024](#f-024-read-live-palladium-status-and-policy) | Read live Palladium status and policy | Supported |
| [F-025](#f-025-inspect-retained-firewall-activity-on-the-device) | Inspect retained firewall activity on the device | Supported |
| [F-026](#f-026-preview-firewall-policy-without-changing-enforcement) | Preview firewall policy without changing enforcement | Supported |
| [F-027](#f-027-apply-safe-live-firewall-changes-with-confirmation) | Apply safe live firewall changes with confirmation | Required |
| [F-028](#f-028-read-eligible-data-through-mcp) | Read eligible data through MCP | Supported |
| [F-029](#f-029-send-eligible-device-changes-through-mcp) | Send eligible device changes through MCP | Supported |
| [F-030](#f-030-maintain-an-owner-only-network-inventory) | Maintain an owner-only network inventory | Required |

## Accounts and Portal

### F-001 Sign in and end sessions

**Supported** in the portal using RSAuth. Sign in with a password or registered passkey and see session controls under Settings. Enable an authenticator factor, complete its challenge, and use a recovery code when the authenticator is unavailable. A hub with account mail lets a person confirm an email address and sign in with a mailed code or link, or recover a forgotten password while keeping the existing second factor. The default bundled ALTCHA check for requesting mail communicates only with the hub. Bootstrap the first administrator with the configured setup token. New passwords require at least 15 characters by default. Expired, ended and role-invalid sessions cannot continue privileged requests or live streams. Administrators invite by display name, username and role, then see a single-use password link once. Approve pending accounts, change role, disable or enable access, and confirm account deletion or password reset. A reset invalidates the current password and sessions, and shows whether passkeys were revoked and confirmed email sign-in remains available. Redeeming the same password link twice must fail on the second attempt; disabling an account must terminate its access without removing the enrolled devices. A user can open a public app while signed out, then sign in and see apps for their role.

### F-002 Use the portal on a small screen or as an installed web app

**Supported**. The portal provides Apps, Devices, Alerts, Logs and Activity, with Settings, Archived, Help and Sign Out in the account menu. App and device detail provide contextual controls. Search and navigation work with no AI provider, and Shift+? opens shortcuts. General Settings stores theme, accent colour and density in the current browser; a density change takes effect locally, and a fresh browser keeps its own appearance settings. Install the web app and open its offline shell. An unreachable hub shows connection state and does not fabricate current readings.

## Enrollment and Device Ownership

### F-003 Enroll and approve a device

**Supported** for administrators. Create a token scoped to the device platform, owner, name, approval choice and Read Only choice. The token carries the hub key pin, is single-use and normally expires after one hour. The agent dials the dedicated TLS listener, creates its own identity, verifies the hub pin, and enrolls. Where approval is required, compare the key fingerprint before approval. A pending device is visible to authorized people but cannot submit normal data. Reuse, expiry, a platform mismatch or a different hub pin fails. On Android, enroll through the app or embed the reusable agent with a host-specific controller.

### F-004 Reject, revoke, archive, delete or replace devices

**Supported** for administrators. Reject a pending enrollment or revoke an active device immediately; the credential stops authorizing reports and commands. Rejected and revoked devices appear in Archived and can be deleted. Replacement enrollment can retain the intended record identity, retires old and pre-announced keys and clears the old device's retained state. A factory reset without replacement creates a new device from a fresh token. Rename and reassignment are audited. Reassignment resets owner defaults and starts personal fields off, even if the administrator assigns the device to themselves.

### F-005 Keep authenticated reporting through outages and rotation

**Supported**. Agents make outbound mutually authenticated HTTPS polls, without opening a device listener. The default desktop/server poll wait is 45 seconds; Android uses scheduled reports without a held poll. Default reporting interval is 15 minutes, minimum one minute. Back off and retry after connection loss, retaining only bounded consented reports and logs, then resume on reconnection. Rotate device and hub keys through overlapping trust and report errors for incomplete rotations. Back up PostgreSQL, the private device-listener key and environment configuration. Restore the database and matching key and configuration, then run the hub restore operation before traffic resumes so a previously ended session or revoked device cannot become valid again. If the device loses its own key, use a fresh enrollment. An incompatible pre-1.0 RSAuth baseline refuses startup; a database rebuild and re-enrollment are required for that change. The Windows and macOS release jobs and artifacts are opt-in via ENABLE_EXE and ENABLE_DMG respectively.

## Data, Consent and Changes

### F-006 Control each field and remove prior data

**Supported**. Only the owner edits the hub policy. Standard fields, including DNS, start on. Personal fields start on for self-enrollment and off when someone else enrolls the device. Sensitive fields are off locally and centrally. Before the first policy, send only operational metadata. On Android, Report Now requests a manual report. The local cadence offers 15 minutes and 60 minutes, subject to the longer hub interval, and an Android battery optimization issue can be shown without inventing a battery value. A pending phone shows its approval fingerprint and a removed phone offers re-enrollment instead of normal reporting. The hub immediately rejects samples for a disabled field, deletes its previous values, history and related alerts, and updates the agent on a subsequent poll. Try disabling DNS, replaying a buffered DNS sample, and enabling it later; the former reading and history do not reappear.

### F-007 Inspect current, stale and unsupported data

**Supported**. Read status, last seen, field state and timestamped values for authorized devices. Current categories include hostname, OS/kernel, model, uptime; CPU, memory, swap, load, disk and inodes, SMART, temperature and battery where applicable; addresses with Local/WireGuard/Tailscale and interface name, DNS and optional ZTNET status; host39 versions, container and service state; and OpenWrt host entries, routes, leases, peers and firewall summary. Android can report whether screen lock is set. Distinguish unshared, unsupported, unavailable, stale and no report yet. A mains-powered machine with no battery source returns no fictitious measurement. Managers cannot read another owner's field data.

### F-008 View and retain numeric history

**Supported**. Numeric fields can be Latest Only or retained for 7, 30 or 90 days as applicable. Keep raw numeric samples for 48 hours and aggregate minimum, maximum and average by hour for longer history. Show authorized charts or request numeric field history for 24 hours, 7, 30 or 90 days, exposing gaps when the device is unavailable. Turning off a metric removes the values authorized before the switch as described in F-006.

### F-009 Apply supported changes with separate approval

**Supported**. An administrator submits typed commands to active devices. OpenWrt accepts allowed DNS server, hosts and static route changes and ZTNET refresh where installed; supported Linux/OpenWrt agents accept signed update commands. Both policies default writes off. Check platform, typed arguments and effective permission before queueing and again at execution. Ask Me sends another administrator's command to the owner with device and exact change details; the owner can approve or decline before expiry. A sender who owns the device skips Ask Me. Terminal results distinguish Applied, Failed, Refused, Expired, Cancelled and unanswered outcomes; queued or sent alone are not proof of success. Remove permission before delivery and see cancellation/refusal. Revoked senders and expired requests cannot dispatch.

### F-010 Enforce Read Only at both ends

**Supported**. Enroll Read Only to lock all writes, including agent update, on the hub and device. Such an agent advertises and loads no write capability. To leave Read Only, enable changes locally with device authority and clear the hub setting as administrator. Advertise only locally enabled capabilities after the transition. A hub toggle by itself still cannot run a change on a locally read-only device.

### F-011 Inspect ownership-scoped Activity

**Supported**. See policy changes, command outcomes, enrollment, renames, changes of owner and other recorded administrative actions. Administrators see all. Other viewers see the entries recorded for their ownership while the device exists; a new owner sees the transfer and their subsequent entries. Deleted device records and legacy entries with unknown owner remain visible only to administrators.

### F-012 Report and install signed agent releases

**Supported** for eligible Linux and OpenWrt agents. Verify the signed manifest, platform artifact and file integrity before installation; report final installation and fresh service health. Transfer artifacts in manifest-bound 256 KiB chunks. A corrupted, inappropriate or interrupted release never reports success. Read Only agents use normal OS package updates. Windows and macOS installers and Android packaging do not imply remote updates on those platforms.

### F-013 Opt in to Android location

**Required**. An Android owner can explicitly turn on both policy layers before the app requests the OS permission. Off, denied or unavailable location leaves enrollment and all other permitted reports working, with no location sample. The current catalog does not supply this workflow.

### F-014 Perform container lifecycle operations

**Required**. An authorized administrator needs eligible Docker/Podman start, stop, restart, removal, inspection, image update and Compose stack identification, with device-local enforcement and explicit results. Live reports of inventory, health and logs are separate supported outcomes. Test a permitted restart and a denied destructive request and compare against actual container state.

## App Launcher and Logging

### F-015 Publish apps by visibility from configuration

**Supported**. Set `APPS_FILE` to a YAML map of apps by key, 1–64 lowercase letters, digits and dashes. An app has a name, description, credential-free HTTP(S) address, optional icon, access, health path, open-in-new-tab and log association. The default level is Signed-In Users. The signed-out view offers Sign In and only Public apps. App detail is read-only, with Open and Open In New Tab; hidden lookups return 404. An icon is a built-in name or absolute SVG/PNG at most 512 KiB, with first-letter fallback. Reload every five seconds and keep the last good configuration on a parse/read error. Administrators see the path, load/error information and line number where available, and can preview the signed-out page. The hub audits old and new app visibility on configuration reload. A valid Public change appears in guest preview and Activity; a malformed edit retains the last successful view. Users cannot create or edit apps in the portal.

### F-016 Check app health

**Supported**. Explicitly enabled checks send GET to the configured path each minute, with up to 16 concurrent checks and no redirect following. A 2xx or 3xx within two seconds is Up, slower successful/redirect response or a 4xx is Degraded, and a 5xx or no answer within ten seconds is Down. Disabled checks stay off. The hub trusts the public roots shipped with the checker, so a service with an untrusted private certificate appears Down even if a locally configured browser can open it. The list shows status and only administrators see details about the check.

### F-017 Pin frequently used apps

**Supported**. Signed-in viewers pin only apps they can see, with starred pins sorted ahead of other tiles. Personal preferences can be sealed on the device with RSAuth vault credentials. The hub keeps sealed data and revision metadata. An unlocked device can read or update its own set; a locked or wrong-vault device cannot silently replace unreadable pins. A guest has no saved pins, and pins never bypass visibility.

### F-018 Link apps to containers

**Supported**. For administrators, show the device, Docker/Podman engine, image, state, health and restart details from consented inventory. Use the explicitly configured device/engine/container first, otherwise the `headquarter.app` label matching the app key. A same-named container alone never links. Distinguish a missing container from an unavailable inventory. Unmatched containers appear only in administrative configuration and never generate app tiles.

### F-019 Collect logs with source-level consent and bounded storage

**Supported** with VictoriaLogs. Linux can offer journal, Docker, Podman and administrator-added file paths, and OpenWrt can offer logread. Show absent sources as Not Installed. Set consent, minimum level (Info And Above initially) and retention by source. File patterns must satisfy the agent's permitted paths after resolution. Devices batch and cap outage buffers. Hub retention defaults to 14 days, with applicable 1–90 day overrides and per-app `keep_days`; expire old data daily and check the global cap every 10 minutes. By default the cap is 1024 MiB, minimum 100 MiB; trim the oldest day from the device using the most storage. The default Compose VictoriaLogs outer limit is 2048 MiB. An absent VictoriaLogs URL means the hub requests no sources. Disabled storage or consent does not display a successful collection. Revocation removes retained lines and rejects delayed arrivals.

### F-020 Search and follow permitted logs

**Supported**. The Logs page and device Logs tab show recent lines, severity, filters and volume; expand, download or follow live where available. For an app, administrators can read and follow associated lines from a consented source, including configured container lines from before linkage. Log queries filter by range, minimum level and search, and a single app query covers at most 91 days. Empty states distinguish collecting, owner denial, source unavailable/off, no link and storage off. Live app streams send status and deduplicated lines oldest first, run up to an hour, allow 16 streams, and check current session, role and sharing each read.

## Alerts and Notifications

### F-021 Detect reported outages and threshold breaches

**Supported**. Built-ins use device availability and consented measurements. Default offline rules are five minutes for ordinary devices and 24 hours for portable devices. CPU and RAM warn above 70% for ten minutes and become critical above 85% for three minutes. Other defaults include load above 2 for 15 minutes, swap above 50%, CPU temperature above 60 °C for two minutes, disk above 85%, inodes above 90%, and disk check failure. Load, swap, temperature and restart thresholds are Warning. Disk, inode, SMART, failed-service and stopped/unhealthy container results are Critical. Watch service or container restarts at five in five minutes and containers stopped or unhealthy for ten minutes. SMART needs the separate opted-in privileged collector. Rootless systemd needs an opted-in user-side timer; a rule can target user:`<uid>/<service-name>`. Plain cron failures lack that systemd service signal. An opted-out service field or removed disk ends its alert as No Longer Watched. A healthy condition for five minutes is Recovered; lost data or a disabled rule is No Longer Watched. Owners see their own alerts, administrators all, with ended alerts held 90 days.

### F-022 Override alert rules and suppress or deliver notices

**Supported**. Configure rules by metric, threshold, duration up to a week, severity, device and named target. Invalid YAML preserves the last valid rules and reports the error. An administrator can silence a rule/device combination for up to a year without stopping detection; an alert still open when silence ends can notify. An owner or administrator acknowledges to stop reminders. Optional ntfy and SMTP send grouped changes, urgent critical notices, recoveries and daily unacknowledged reminders; each failing channel retries independently, up to 30 minutes between attempts, and reports trouble after three failures. A test message checks configured channels. No hub-self-down notice is available from an offline hub.

## Optional Integrations

### F-023 Report ZTNET state without making it mandatory

**Supported**. Installing ZTNET can optionally provision the released Headquarter agent. The agent reports consented local tailnet state; an eligible OpenWrt change can request a fresh name view. It collects the same supported system and application log sources under the same consent. With ZTNET missing, normal agents and hub use continue.

### F-024 Read live Palladium status and policy

**Supported** for opted-in Linux agents using live enrolled connections. Administrators can read status; saved/effective policy, scope and details need eligible owner access or an active named grant and local authorization. Destination values require a separate scope and stay hidden by default. The owner can list, set (including optional expiry) and revoke grants with a revision, and conflicting revisions require a refresh. A disabled feature, disconnected agent, unsupported version, stopped service or denied permission yields its corresponding unavailable or access state. The optional external Palladium link uses the authorized stable device mapping and opens without hub credentials or an opener.

### F-025 Inspect retained firewall activity on the device

**Supported** for specifically authorized interactive administrators. Open a redacted page by default, page older results before incremental changes, and close the view. Destination access is independently granted. A container view binds every operation to the selected current device, target, runtime, instance, owner UID and incarnation. Each successful response supplies the next one-use receipt, expiring within 45 seconds. Changed access, device replacement, logout or connection change invalidates receipts. A recovered result warns earlier lines may be missing. Responses are no-store; payload does not enter durable hub storage. Volatile reuse requires the same authorized session, live connection and fresh agent proof. Process memory is the default, optional persistence-disabled Valkey is bounded, and the cache lifetime is at most 60 seconds. A fresh read can still show on-device history older than the cache lifetime.

### F-026 Preview firewall policy without changing enforcement

**Supported**. The device Firewall tab offers eligible interactive administrators with Policy read and Management consent a typed preview built from the current rules revision. The Container Firewall preview also requires an eligible selected workload binding, even for a workload with no saved rule. Display the agent validation result while saved rules and effective enforcement stay unchanged. A changed revision or workload incarnation invalidates selection or preview; refresh and reselect before retrying.

### F-027 Apply safe live firewall changes with confirmation

**Required**. Interactive administrators with device-side management authorization need eligible typed device and workload rule operations, import/export, and enforcement and retention controls. Bind preview and application to the unchanged rule revision and workload identity. Explicitly confirm destructive changes, verify the outcome and restore prior effective state on an unconfirmed or failed application where applicable. An offline device or revoked permission fails without queueing or persisting firewall commands or results. F-026 supplies preview.

### F-028 Read eligible data through MCP

**Supported** through a separate optional process over local stdio or Streamable HTTP with OAuth. Read whoami, devices, device details, telemetry, numeric history, policy, commands, Activity and administrator app logs under current hub authorization. Profile login retains a credential, logout revokes it and survives server errors for retry. Read-only mode requires `AUTH_READ_CREDENTIALS=true`, exchanges the temporary session for a one-day revocable read credential, and uses dedicated GET routes. Interactive-only endpoints reject the delegated credential. HTTP grants are held in memory, use one-hour access tokens and rotating refresh tokens, and end on revocation or restart. For accounts with authenticator factors use stdio.

### F-029 Send eligible device changes through MCP

**Supported** through a regular, write-capable Administrator stdio profile or hosted grant. Send one typed change in F-009 to 1–50 devices. The tool signals that confirmation is needed; device owners still approve in the portal when Ask Me is on. The owner can decline an eligible pending change. Read-only connections expose no write tools. Device registration, owner policy editing and delegated firewall management remain outside MCP.

### F-030 Maintain an owner-only network inventory

**Required**. Maintain the owner's machines and IoT devices, purposes, hardware addresses, peer ranges and ownership, domains and host names and a diagram derived from the same data. Read available addresses from ZTNET on demand. Another account cannot read the private inventory. The integration depends on the lab hosting the hub.

## Open Questions

- F-006 to F-008. The current product limits foreign device data for Managers and deletes field history on unsharing. Confirm those durable policy choices against the outstanding decision records.
- F-003 and F-012. Decide long-term Android distribution, device update channels, release-key custody and an apt feed. Confirm supported behavior on physical Android OEMs, macOS and Windows. Windows Event Log collection has no settled commitment.
- F-007 and F-013. Confirm per-platform router performance and the measurable Android battery budget. The targets are roughly 8–16 MB flash and 128 MB RAM on small routers alongside WireGuard, without a settled end-to-end performance threshold.
- F-015 and F-019. Confirm whether device file-log source configuration moves to a file and whether the portal should display widgets for all configured retention caps. The current app configuration is read-only.
- F-021. Confirm whether app-down and expiring certificates belong to the alert catalog.
- F-027. Confirm remaining policy-operation parity, what monitoring is sufficient for rollback, and which controls are available in the global and container-only views.
- F-029. Hosted browser sign-in for accounts with authenticator factors and OpenID Connect remain unresolved. The accepted remote-shell and wider desktop-client scope also needs a decision before a rebuild can claim either path.
