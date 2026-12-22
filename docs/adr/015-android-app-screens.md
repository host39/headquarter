# ADR-015: One Android App With Screens

## Status

Accepted

## Context

[ADR-013](./013-android-agent-without-ui.md) built the Android agent without screens and left one app or two open. Issue #11 asks for that decision, for a cadence people can change, and for push or polling. The approved design (#10) draws one app: Home, Devices, Apps, This Phone and Settings for administrators, and a form that enrolls the phone. The portal for every one of those places except This Phone already exists as a web app that fits a phone.

## Decision

- **One app.** The screens join the agent under `com.host39.headquarter`: one install, one battery exemption, one update.
- **Native only where the phone itself is the subject.** Enroll This Phone and This Phone are native, on platform APIs like the agent. The other places are the hub's web portal in a WebView, so they are written once and always match the hub's version.
- **The page cannot reach the agent.** There is no script bridge. The web app recognizes the app by its user agent and adds This Phone to its bar as a link, `headquarter://this-phone`, which carries the places the person's role may open. That link only opens a screen.
- **The portal's session and the device key stay apart.** People sign in to the portal in the WebView; the agent uses its own key and pinned connection and never the portal's.
- **The portal is HTTPS only** and accepts authorities the phone's user installed, because home labs run their own. The agent's connection accepts only the hub key it pinned, whatever is installed.
- **Enrollment by the phone's own camera app.** The portal shows a code with an address of the portal and the token after `#`, which browsers do not send to the server. That page opens the app with the form filled in. A link never enrolls by itself, and an enrolled phone ignores it. The form does not show the portal's address, so a link may only add a port to the hub's host, never name another host.
- **The phone's side decides.** What it shares and the shortest interval it accepts are the device policy ([ADR-010](./010-consent-and-permission-model.md)), set on This Phone. The hub learns the interval with the policy and counts a phone as online by the longer of the two.
- **Polling, no push.** A push service would put a third party between the hub and the phone, and nothing on the hub needs a phone within minutes.
- **No new permission.** Location stays off and is not requested, call logs are never collected, and the camera belongs to the camera app.

## Consequences

### Positive

- Every portal feature reaches the phone with the hub's next deployment, without a new APK.
- A phone enrolls without a computer.
- The app still asks for no dangerous permission and has no Google services.

### Negative

- Passkeys and security keys do not work inside the WebView; people sign in with a password and a code there.
- The portal's places need the hub to be reachable; This Phone works without it.
- The portal looks as good as the phone's WebView is current.

### Neutral

- The scheme `headquarter://` can be claimed by another app on the phone. It could then see an enrollment token, which works once, expires, and leads to a device an administrator has to approve.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Two apps, agent and portal | Two installs and two updates for one phone; the design draws one |
| Every place native | A second portal to build and keep in step with the web app |
| Tauri shell as in other host39 apps | Brings AndroidX and a second runtime next to the agent; the shell would only hold a WebView |
| Script bridge between page and agent | Code from the hub could then change what the phone shares |
| Scanner inside the app | Camera permission and a decoder for something the phone's camera app already does |
| Push through Google or UnifiedPush | A third party, or another app to install, for no need |

## References

- Issues #10 and #11
- [ADR-008](./008-agent-transport-and-wire-protocol.md), [ADR-009](./009-device-enrollment-identity-and-trust.md), [ADR-010](./010-consent-and-permission-model.md), [ADR-013](./013-android-agent-without-ui.md)
