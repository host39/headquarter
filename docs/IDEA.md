# Idea

[requirements.md](product/requirements.md) holds the detailed requirements and [ARCHITECTURE.md](ARCHITECTURE.md) how they are built.

## The Idea

Headquarter provides Intune-like administration for an entire self-hosted lab, not just its main server. It is a central portal where the operator sees the devices and apps of the homelab, watches their health, hears about problems and makes routine changes without signing in to each device. It gives the operator useful current and historical data without turning monitoring into surveillance or creating a new vulnerability.

## Who Uses It

| Role | May |
| --- | --- |
| Administrator | Run the hub, enroll and approve devices, see what owners share and make the changes owners allow |
| Manager | Open the apps up to the Managers level and use their own devices as a user does |
| User | Open apps, see their own devices and decide what those share and accept |
| Guest | Open the apps marked Public, without signing in |

The person who owns a device decides for it, whatever their role. [ADR-010](adr/010-consent-and-permission-model.md) defines the roles exactly.

## What It Does

1. A person must be able to host the hub on the lab's main server and use it from a browser, phone or desktop.
2. An administrator must be able to enroll a device so that its background component keeps working with no management window open.
3. A device owner must be able to control each metric, including whether the administrator can change anything.
4. The hub must show which devices are online, when offline ones were last seen, and current facts such as local and VPN addresses and DNS settings.
5. The hub must keep useful history of changing measurements where the device supports it, and mark values as unavailable, opted out or stale.
6. An administrator must be able to apply a supported change, such as DNS or a static route on an OpenWrt router, and tell whether it took effect.
7. A person must be able to launch the lab's apps from one page that can be searched and shows whether each is up.
8. An administrator must be able to see the containers on each host and start, stop, restart and remove them, read their logs, inspect them, update their images and know their Compose stack.
9. The hub must collect logs from devices and apps and let an administrator search, follow and download them.
10. The hub must alert by push and email when a device or service has a problem, and keep the alert history.
11. An AI assistant must be able to read portal information and take permitted actions, while monitoring and settings work without any AI service.

## Rules

- Headquarter runs on its own. It never requires ZTNET, Palladium or Proton Pack, and each of those runs on its own too.
- ZTNET is a simple network app that offers the Headquarter agent as an optional part ([ADR-006](adr/006-shared-device-component-with-ztnet.md)). The same Android agent source works in Headquarter's app and inside ZTNET ([#205](https://github.com/host39/headquarter/issues/205), planned).
- Headquarter owns the device agent. Other apps include it and do not copy its monitoring code.
- DNS reporting starts on and the owner can turn it off. Reporting a value never grants permission to change it.
- Location is optional, off until explicitly enabled, and its permission is not requested before that. The phone works without it.
- Call logs and network traffic logs are excluded from collection. An opted-in agent can read device-retained Palladium firewall decisions on demand for an authorized live view ([ADR-014](adr/014-no-traffic-logs.md)).
- Read-only enrollment is a real option. View and change permissions stay separate.
- Unsupported or unapproved actions never appear to succeed.
- Apps come from a config file and have one of four access levels, Public, Signed-In Users, Managers and Administrators. There is no per-person or per-group visibility.
- The device owner sets how often a device reports and which hub it reports to.
- Data adapts to the device. A mains-powered desktop gets no invented battery value.
- Battery life and small-router limits come before new features. Measure what is useful for each device instead of using one schema for all.

## Platforms and Constraints

- Android, Linux and OpenWrt come first, the main x86 server included, then macOS, Windows and other router systems such as TP-Link where third-party installs are possible.
- Routers have about 8 or 16 MB of flash and 128 MB of RAM and keep routing well with a VPN such as WireGuard running. Rust is not mandatory on them.
- The hub is self-hosted on the lab's main server. Running it in containers is optional.
- There is no iOS app; an iPhone uses the portal in Safari ([ADR-016](adr/016-ios-scope.md)).
- Labels, buttons, headings and tabs use title case, "Homelab" is one word, and the desktop layout is dense ([UI rules](product/requirements.md#ui-rules)).

## Not Doing

- Call logs, network traffic logs and surveillance in general.
- An iOS agent or app.
- Managing apps through add, edit, upload or delete screens in the portal.
- Per-person or per-group app visibility.

## Later

- Alerts for apps that are down and certificates that expire.
- Phone and desktop client apps beyond the Android app.
- A remote shell on a device, optional, off by default and for administrators only ([multi-node notes](multi-node-architecture.md)).
- The inventory and diagram of the home network, visible to the owner only ([#197](https://github.com/host39/headquarter/issues/197)).
- Password recovery by email on hubs that set up mail ([#204](https://github.com/host39/headquarter/issues/204)).

## Assumptions

- The defaults in the [accepted decision records](adr/README.md), such as retention times, size caps and report intervals, stand until the owner changes them. Several records say they are recommendations.
- Headquarter can report device health, show devices and apps, and apply its own device changes on its own. Palladium and Proton Pack integrations are optional.
- Container actions and uptime history are still wanted. The README lists them and no open issue carries them.

## Open Questions

- May a Manager see field values of other people's devices ([ADR-010](adr/010-consent-and-permission-model.md))?
- Does turning a field off delete its history, as built, or let it expire ([ADR-010](adr/010-consent-and-permission-model.md))?
- Does anything about apps stay editable in the UI, and do device log sources move to a config file ([requirements](product/requirements.md#open-questions))?
- Where do release signing keys live, and is there an apt repository ([ADR-012](adr/012-agent-packaging-signing-and-updates.md))?
- Does the Android agent update itself or through a third-party store, and does the owner register as a verified Android developer ([ADR-013](adr/013-android-agent-without-ui.md))?
- Should the Windows agent read the Windows Event Log ([ADR-017](adr/017-windows-agent.md))?

## Words

| Word | Meaning |
| --- | --- |
| Hub | The server, API and web portal on the lab's main machine |
| Agent | The program on a managed device that reports to the hub and runs approved changes |
| Device owner | The person who decides what a device shares and accepts |
| Field | One thing a device can report, with its own switch |
| App | A service of the lab shown as a tile in the portal |

## What to Validate

1. A phone enrolls, is approved and shares battery but not location.
2. A Linux host shows useful history, and an alert reaches the operator when it crosses a limit.
3. An approved change on an OpenWrt router becomes visible without slowing the network.
4. A guest sees only Public apps, and a signed-in user sees the apps of their level.
