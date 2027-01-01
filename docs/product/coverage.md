# Requirement Coverage

This page maps every requirement in [requirements.md](requirements.md) to the issue that delivers it, the decision that settles it, or the later phase that owns it. It was checked against the open and closed issues on 2026-12-19 (issue #4).

The statuses below are from that day, before the hub, the agents and the web portal were built. Every row is either planned in an issue, decided, deferred to a later phase, or a gap filed as a new issue.

## Status Values

| Status | Meaning |
| --- | --- |
| Planned | An open issue in this phase carries the requirement. |
| Decision | The requirement is settled in the issue body or the design review. |
| Open | A research or decision issue still has to settle it. |
| Later | The work belongs to a later phase: web, phone, desktop, or other platforms. |
| Gap | No issue carried it. A follow-up issue was filed (see Gaps Filed). |

## Enroll and Manage Devices

| ID | Requirement | Covered by | Status |
| --- | --- | --- | --- |
| R01 | Administration service hosted on the main server | #6, #32 | Planned |
| R02 | Background components keep working without a management window open | #27 | Planned |
| R03 | Portal usable from browser, phone and desktop | #10 (web), #11 (phone, one role-aware app) | Later |
| R04 | Enrolling a device does not grant portal access | #6, #24 | Planned |
| R05 | Online state, last seen, local and VPN addresses, DNS configuration at a glance | #7, #26, #10, #42 | Planned |
| R06 | History for changing metrics where the device supports it | #7, #22 | Planned |
| R07 | Unavailable, opted-out and stale values are clearly marked | #7, #10 | Planned |
| R08 | Data adapts to the device; battery only where a battery exists | #28, #14, #11 | Planned |
| R09 | Phone lock status and host39 app versions where obtainable | #7, #11 | Planned |
| R10 | Call logs are never collected | #7, #11, #21 | Decision |
| R11 | Location is optional, off by default, and not requested unless enabled | #7, #11, #21 | Planned |
| R12 | The phone works without the location permission | #11 | Planned |

## Additional Project Details: Enrollment and Portal

| ID | Requirement | Covered by | Status |
| --- | --- | --- | --- |
| R13 | Central portal and API on the main server; containers optional | #32 | Planned |
| R14 | Access limited to authorized users | #24 | Planned |
| R15 | Human-facing portal separated from background device components | #6, #26, #27 | Planned |
| R16 | Android as separate system and admin APKs, or one role-aware APK | #11 (open decision in its scope) | Open |
| R17 | Battery, CPU, RAM, disk, DNS, inside and outside VPN IPs, lock status, app versions and update status | #7, #28, #14, #11 | Planned |
| R18 | Readable and writable fields chosen per platform | #25 | Planned |
| R19 | Every field has an individual control | #21, #7 | Planned |

## Consent and Routine Changes

| ID | Requirement | Covered by | Status |
| --- | --- | --- | --- |
| R20 | Owner controls each category of data and where it goes | #20, #21 | Planned |
| R21 | DNS reporting starts on and is opt-out | #21, #7 | Planned |
| R22 | Read-only enrollment is a real option; view and change permissions are separate | #8, #21, #24 | Planned |
| R23 | Reporting DNS does not grant permission to change DNS | #8, #21 | Planned |
| R24 | Admin applies a supported OpenWrt change (DNS, static route) and sees whether it took effect | #30 | Planned |
| R25 | Unsupported or unapproved actions never appear to succeed | #8, #27, #30 | Planned |
| R26 | Owner configures reporting frequency without hurting battery or performance | #19, #27, #7 | Planned |
| R27 | Lab assistant can use portal information | #9 | Planned |
| R28 | Administratively permitted actions available on the same surface as the assistant | #9 | Planned |
| R29 | Monitoring and settings work without an AI service | #9 (MCP is an extra surface), #10 | Planned |

## Additional Project Details: Consent, Transport and Portal

| ID | Requirement | Covered by | Status |
| --- | --- | --- | --- |
| R30 | Read and write permissions kept separate; privileges only where authorized and necessary | #21, #8 | Planned |
| R31 | Devices configure the self-hosted destination and reporting cadence | #20, #27 | Planned |
| R32 | Secure communications | #19, #20, #33 | Planned |
| R33 | Low battery impact verified | #11, #18, #29 | Planned |
| R34 | Push versus central polling compared and decided | #19 | Open |
| R35 | Portal shows online state, addresses, settings, RAM history and approved remote changes | #10, #7, #30 | Later |
| R36 | History is not implied for every metric | #22 | Planned |

## Rollout and Success

| ID | Requirement | Covered by | Status |
| --- | --- | --- | --- |
| R37 | Start with Android, Linux and OpenWrt; include the main x86 server | #11, #13, #14, #32 | Planned |
| R38 | Later: macOS, Windows and other router systems such as TP-Link; no iOS ([ADR-016](../adr/016-ios-scope.md)) | #93 (Windows, built), #91 (macOS, built), #15 | Partly built |
| R39 | System component needs no AI; central data and actions exposed through MCP | #9 | Planned |
| R40 | Footprint near 8 or 16 MB flash and 128 MB RAM alongside WireGuard | #18, #14, #29 | Planned |
| R41 | Lightest appropriate implementation; Rust not mandatory on routers | #18 | Open |
| R42 | Shared device component resolved before either project starts | #5, [ADR-006](../adr/006-shared-device-component-with-ztnet.md) | Decided |
| R43 | Small routers keep their main job while Headquarter and a VPN run | #14, #18, #29 | Planned |
| R44 | Decide with ZTNET whether one install serves users who need both | #5, [ADR-006](../adr/006-shared-device-component-with-ztnet.md) | Decided |
| R45 | First demonstration: phone shares battery but not location, Linux host shows history, OpenWrt change is visible | #11, #13, #30 (acceptance run, no issue of its own) | Planned |

## UI Design Review (December 16, 2026)

These requirements come from the design review and the design signed off on December 19, 2026. They belong to the web and phone portal, so they are later-phase client work, which the phase scope flags as a conflict to settle.

| ID | Requirement | Covered by | Status |
| --- | --- | --- | --- |
| R46 | Four app access levels; new apps default to Signed-In Users | #35; backend built ([apps.md](../apps.md)) | Later |
| R47 | Signed-out page shows Public apps and a Sign In button | #38 | Later |
| R48 | Apps defined in a config file; read-only App Configuration for administrators | #39; backend built ([apps.md](../apps.md)) | Later |
| R49 | Read-only App Details pop-up; icon key names a built-in icon or a file path | #40 | Later |
| R50 | Apps page with real icons, pinned first, no filters or groups | #41 | Later |
| R51 | Network rows lead with the IP address | #42 | Later |
| R52 | Sidebar cleanup | #43 | Later |
| R53 | Agents collect logs from journal, containers, logread and added paths | #36 | Planned |
| R54 | Logs screen with volume chart, filters, Live and download | #44 | Later |
| R55 | Device Logs tab | #45 | Later |
| R56 | Apps collect their own logs, with per-app retention and a default | #46; backend built ([apps.md](../apps.md)) | Later |
| R57 | Docker and Podman containers reported by the agent | #37 | Later |
| R58 | No per-person or per-group app visibility; four levels only (the signed-off design lists it as open again) | #35, #41 | Decision |
| R59 | Tile click opens app details for everyone who sees the tile | #35, #41 | Decision |
| R60 | Log storage has a configurable total cap; oldest lines deleted first | #46, #22; backend built ([apps.md](../apps.md)) | Planned |
| R61 | Signed-out guests see only Public tiles | #35, #38 | Decision |
| R62 | Logs carry a consent field per source | #21 ([ADR-010](../adr/010-consent-and-permission-model.md)), #51 | Decision |
| R63 | Device log buffers have a size cap for small routers | #52 (filed as a gap, see below) | Planned |
| R64 | UI rules: title case, capitalised app names, dense desktop, pop-up create flows, no hint text | #10 (UI guide) | Later |
| R65 | Administrators see where an app runs and its container's logs, recent and live; unmatched containers listed | #99; backend built ([apps.md](../apps.md)), screens in #40, #44 | Later |
| R66 | Installing ZTNET optionally makes the Headquarter connection, and network status reaches Headquarter | #5, [ADR-006](../adr/006-shared-device-component-with-ztnet.md) (confirmed 2026-12-19), #105, host39/ztnet#27, host39/ztnet#28 | Planned |
| R67 | The agent ZTNET installs collects system logs (journal, logread) as well as application logs | #36, host39/ztnet#27, host39/ztnet#28 | Planned |

## Gaps Filed

| Issue | Covers | Why it was filed |
| --- | --- | --- |
| [#51](https://github.com/host39/headquarter/issues/51) | R62 | #21 does not list logs as a consent field, though #36 needs it. |
| [#52](https://github.com/host39/headquarter/issues/52) | R63 | The on-device log buffer needs a cap, and no issue owned it. |

## Open Decisions Recorded Here

These stay open until their issues settle them. They are listed so they are not lost.

- R16: one role-aware Android app or two APKs (#11).
- R34: push versus central polling (#19).
- R41: the agent language and whether routers get a separate build (#18).
- R48: whether anything about apps stays editable in the UI (#39).
- R53: whether device log sources move to a config file like apps (#36, #45).

## Scope Notes

- Client rows (R03, R35, R46 to R57, R61 to R62, R64 where they describe screens) are later-phase work. This phase builds the API server and device agents.
- Traffic-log collection is permanently excluded (owner decision, 2026-12-20, [ADR-014](../adr/014-no-traffic-logs.md)). That exclusion covers per-connection, flow and traffic telemetry from routers or devices, so host39/ztnet#22 was closed as not planned. [Headquarter #208](https://github.com/host39/headquarter/issues/208) covers authorized live reads of device-retained Palladium decisions without durable hub storage.
- R10 (no call logs) is a permanent exclusion, not a feature. It is enforced through the field catalog in #25 and the consent model in #21.
- [IDEA.md](../IDEA.md) started from the idea text in #4 and has since been reshaped. [requirements.md](requirements.md) matches the text in #4 apart from the top-level `#` heading, which the repository file adds. It also keeps the UI design review section added in PR 47, which the issue text does not have.
