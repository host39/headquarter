# ADR-016: No iOS App, the Portal in Safari Instead

## Status

Accepted (recommended default from the #12 research; the owner may still change it)

## Context

Issue #12 asks what an iPhone can report, run in the background and administer before anyone commits to an iOS app. Two limits come from the owner: there is no Apple Developer Program membership, and iPhone apps are distributed only through AltStore Classic, which signs an app with the free Apple Account of the person who installs it.

That sets these bounds:

- **A signature lasts 7 days.** The app then stops opening until AltStore has signed it again through AltServer, a program on a computer the phone can reach. AltStore tries this in the background ([AltStore](https://faq.altstore.io/altstore-classic/your-altstore)).
- **Three sideloaded apps can be active at once** on a phone with a free account ([AltStore](https://faq.altstore.io/altstore-classic/activating-apps)). AltStore's own code counts AltStore among them, which leaves two.
- **No push notifications and no network extensions.** Apple keeps both for members of its paid program ([push](https://developer.apple.com/forums/thread/811929), [network extensions](https://developer.apple.com/forums/thread/825136)).

## Decision

**Defer the iOS agent and app.** An iPhone uses the hub's web portal in Safari, added to the Home Screen. The hub already serves the icon and the web manifest for that.

What each part of Headquarter would get on an iPhone:

| Function | With a free account | Why |
| --- | --- | --- |
| Administer other devices | **Yes, in Safari** | The portal is a web app. Passkeys work in Safari and not in an app's web view ([ADR-015](./015-android-app-screens.md)) |
| Report in the background | **Not reliably** | iOS alone decides when a background refresh runs and gives it up to [30 seconds](https://developer.apple.com/documentation/backgroundtasks/choosing-background-strategies-for-your-app). Apple calls gaps of many hours [expected](https://developer.apple.com/forums/thread/862563) |
| Be woken by the hub | **No** | Needs push notifications |
| Keep running unattended | **No** | The app stops after 7 days without AltServer |
| Update from the hub (`agent.update`) | **No** | An app cannot install an app; AltStore does |
| Change DNS, hosts or routes | **No** | No access for an app, and a VPN or DNS app needs network extensions |
| Manage the phone itself (lock, restart, installed apps) | **No** | This is Apple's device management. It is [for enterprise use, with a capability to request](https://developer.apple.com/documentation/devicemanagement/commands-and-queries), and [needs Apple's push service](https://support.apple.com/guide/deployment/intro-to-device-management-profiles-depc0aadd3fe/web) with a certificate |

What an app could read of the phone it runs on, by catalog id. This comes from Apple's public interfaces and was not tried on a phone:

| Field | On iOS |
| --- | --- |
| `device.os`, `device.model`, `device.kernel`, `device.uptime` | Yes |
| `device.hostname` | Only "iPhone": the name a person gave the phone needs an entitlement [granted by Apple](https://developer.apple.com/documentation/uikit/uidevice/name) |
| `device.lock` | Yes, whether a passcode is set |
| `health.battery`, `health.disk`, `health.memory` | Yes |
| `net.addresses` | Yes |
| `health.temperature` | No, only a level from nominal to critical |
| `health.cpu`, `health.load`, `net.dns` | No supported source for the whole phone |
| `apps.host39` | Only whether an app with a known link scheme is installed, not its version |
| `containers.list`, `router.*`, `logs.*` | No |

The readable fields are not the problem. A monitoring agent that reports at times iOS picks, and goes silent after a week when a computer was off, would show a healthy phone as Offline and teach people to ignore that state. It would also take one of the two free places for apps on the phone.

**Revisit** when the owner joins the Apple Developer Program, or when Apple lets a free account sign for longer. The agent core is Rust and already runs as a library on Android ([ADR-013](./013-android-agent-without-ui.md)), so an iOS shell can reuse it then.

## Consequences

### Positive

- Administrators have every portal feature on an iPhone today, with passkeys, and nothing to refresh every 7 days.
- Both free app places on the phone stay available for apps that need them.
- No iOS code to build, test and maintain.

### Negative

- Headquarter shows nothing about iPhones: no battery, no storage, no online state.
- The portal on an iPhone needs a browser that trusts the hub's certificate. A home lab with its own authority has to install it on the phone.

### Neutral

- R38 stays open for iOS as Later, with this decision as the reason.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Agent app through AltStore Classic | Reports at times iOS picks and stops after 7 days without AltServer |
| App that reports only while it is open | A phone would look Offline almost always |
| Portal in an app's web view | Loses passkeys and takes an app place, and adds nothing over Safari |
| Apple's device management | Needs the paid program and Apple's push service, and is meant for organizations |
| Reports from an automation in Apple's Shortcuts app | Needs no app, but the hub would have to accept a plain token in place of the device key ([ADR-009](./009-device-enrollment-identity-and-trust.md)) |

## References

- Issue #12
- [ADR-010](./010-consent-and-permission-model.md), [ADR-012](./012-agent-packaging-signing-and-updates.md)
