# ADR-009: Device Enrollment, Identity, and Trust

## Status

Accepted (recommended default from the #20 research; the owner may still change it)

## Context

An agent with write capabilities is effectively root on its device, so how a device joins the hub and how each side proves who it is afterwards is the most security-sensitive part of Headquarter. Issue #20 asks for enrollment, device identity, hub identity, rotation, revocation, re-enrollment, and a threat model.

Constraints from earlier decisions:

- People sign in to the administration API through RSAuth ([ADR-005](./005-authentication-with-rsauth.md)). Devices never use RSAuth sessions, and the two credential types stay apart (#24, #26).
- The agent is one small Rust binary with no async runtime, rustls on aws-lc-rs with hybrid post-quantum key exchange, and no public root store ([ADR-007](./007-agent-language-and-footprint.md)).
- The agent always dials out over HTTPS with a long poll; the device listener binds to private address ranges by default ([ADR-008](./008-agent-transport-and-wire-protocol.md), #26).
- The hub is self-hosted, usually reached by a private IP address or an internal name with no public certificate.
- Routers often have no real time clock. OpenWrt's `sysfixtime` sets the boot clock from the newest file time under `/etc`, which can be days or months off until NTP syncs. Some routers gather boot entropy slowly.
- ZTNET may bundle the agent, with a separate network key ([ADR-006](./006-shared-device-component-with-ztnet.md)).
- Decided by the owner: no SSH or shell in Headquarter and SSH keys are never stored (#8); commands are permission-checked and audited.

## Decision

### Summary

- **Mutual TLS with self-generated keys and pinned public keys on both sides.** The device generates an Ed25519 key pair at enrollment and presents a self-signed certificate. The hub knows each device by the SHA-256 hash of its public key (the Subject Public Key Info, as in RFC 7469 pins). The agent knows the hub by the same kind of hash, delivered inside the enrollment token. There is no certificate authority on either side, and neither side checks certificate names or dates.
- **One-time enrollment tokens** created by an administrator, single use, short-lived, bound to the device settings the administrator chose, and stored on the hub only as a hash.
- **Approval on by default.** A new device waits in Pending until an administrator approves it after comparing a short key fingerprint.
- **Revocation is a database state checked on every request**, so a revoked device is refused at once.

### Enrollment Token

- The administrator creates a token in the portal with the options the design in #10 draws (#6): device name, device type (Linux, OpenWrt Router, Android later), owner (an RSAuth user), expiry, Read Only, Require Approval, and optionally an existing device it replaces (see Re-Enrollment).
- **Format:** `hq1.<id>.<secret>.<hub-pin>` in base64url. `id` is a lookup handle, `secret` is 128 random bits from the hub's OS random generator, and `hub-pin` is the SHA-256 of the hub device listener's public key (43 characters). One string carries both the credential and the trust anchor, like `kubeadm join` with `--discovery-token-ca-cert-hash`.
- **Storage:** the hub stores the id, the SHA-256 of the secret (the secret has full entropy, so a slow hash adds nothing), the bindings, the expiry, and when it was used. The secret is shown once in the portal and never logged. Comparison is constant time.
- **Single use.** Enrollment consumes the token in the same transaction that creates the device. A second use fails with a message that tells the administrator the token was already used.
- **Short expiry.** Default 1 hour; the portal offers 1 hour, 24 hours, and 7 days (#10). The hub's clock judges expiry, so the device clock does not matter.
- **Bindings are enforced.** The device type in the token must match the platform the agent reports. Read Only and the owner come from the token, not from the agent.
- **Delivery on the device:** `headquarter-agent enroll <hub-url> --token-file <path>` or the token on standard input, so it stays out of shell history and process lists. The portal shows the full command. The agent deletes its copy of the token after a successful enrollment. The hub address is separate from the token because the path to the hub (LAN address, VPN address) can differ per device.
- **ZTNET bundle:** the ZTNET installer passes the same token to the Headquarter agent; the network component never sees or stores it (ADR-006).

### Enrollment Flow

1. The agent reads the token, checks its format, and keeps the hub pin.
2. It generates a new Ed25519 key pair with the OS random generator (`getrandom`, blocking until the kernel generator is seeded) and writes the private key to its state directory (mode `0600`, directory `0700`, owned by the agent's user).
3. It builds a minimal self-signed certificate for the key: no names that matter, `notBefore` in 1970, `notAfter` 9999-12-31 (RFC 5280's value for "no expiry").
4. It opens TLS to the hub's device listener with that certificate as its client certificate, and accepts the server only if the hash of the server's public key equals the pin (see Hub Identity).
5. It sends Enroll ([ADR-008](./008-agent-transport-and-wire-protocol.md)): token id and secret, platform, hostname, agent and protocol version, capabilities. The TLS handshake has already proved the agent holds the private key that matches the certificate.
6. The hub checks the token, records the device with its public key, algorithm and key hash, consumes the token, and answers with the device id, the state (Pending or Active), and its settings.
7. The agent prints the device id and the key fingerprint, and starts its poll loop.

### Device States

| State | Meaning | What the device may do |
| --- | --- | --- |
| Pending | Enrolled, waiting for approval | Poll only; the poll answers Pending with the full wait time; no reports stored, no commands |
| Active | Approved, or enrolled with a token that did not require approval | Everything ADR-008 lists, within its policy |
| Rejected | An administrator declined the pending device | Refused (403); the key can never be used again |
| Revoked | An administrator revoked an active device | Refused (403); the key can never be used again; history kept under Archived |

### Approval

- **Require Approval defaults to on** (the Settings default in #6). Administrators can turn it off per token for devices they enroll themselves at the console.
- The pending entry shows the device name and type from the token, the hostname and platform the agent sent, the source address, the time, and the **key fingerprint**: the first 100 bits of the key hash in base32, in groups of four characters. The agent prints the same fingerprint at enrollment and on `headquarter-agent status`. The administrator compares them when the device is at hand; this catches a stolen token used from somewhere else.
- Approving, rejecting, creating tokens, rotating and revoking need the RSAuth administrator role and are written to the audit log (#8).

### Device Identity on the Wire

- **The device listener requires a client certificate on every connection.** A connection without one fails in the handshake. The listener accepts any well-formed certificate whose key uses an allowed algorithm; the TLS 1.3 `CertificateVerify` message proves possession. Authorization happens per request: the hub looks up the key hash; Enroll is the only route an unknown key may call, and only with a valid token.
- **Every authenticated request reloads the device state** (or uses a cache that revocation clears), like RSAuth's guard does for people.
- **No TLS session resumption and no 0-RTT data** on the device listener. Connections live long with keep-alive (ADR-008), so full handshakes are rare, and turning both off removes replay and stale-identity questions.
- **Algorithm:** Ed25519 for device keys. The device record stores the algorithm with the key, so a later move to ML-DSA (which rustls 0.23.44 and later verify with aws-lc-rs) is a key rotation, not a format change.
- **Separate from RSAuth.** The device listener ignores `Authorization` headers and RSAuth cookies; the administration API never accepts client certificates. They are different listeners on different ports (#26).
- **No proxy may terminate device TLS.** The hub terminates the device listener's TLS itself. An operator who must put a proxy in front forwards raw TCP (for example nginx `stream`, HAProxy `mode tcp`, or a Traefik TCP router with TLS passthrough). The web and administration API can still sit behind an ordinary HTTPS reverse proxy.

### Hub Identity

- The hub generates its own device listener key pair (Ed25519) at setup and keeps the private key in a file outside the database (mode `0600`), so a database backup does not hold it. It serves a self-signed certificate for that key with the same fixed dates.
- The agent's certificate verifier accepts the server when the SHA-256 of the server certificate's public key is in its pin list and the TLS 1.3 signature checks out with that key. It ignores names and dates. This makes TLS independent of the device clock and of the hub's address.
- The agent stores the pin list in its state file next to its key.
- **Hub key rotation:** an administrator starts a rotation; the hub generates the next key and sends both pins in Settings. Each agent stores the new pin when it receives it. When the administrator completes the rotation, the hub switches to the new key, and agents drop the old pin after their first successful connection with the new one. The portal shows which devices have not yet stored the new pin; devices that missed the whole window must re-enroll.
- **Hub key compromise:** an emergency rotation replaces the key without an overlap. Every device then fails the pin check and has to re-enroll. This is deliberate: a pin update delivered over a connection the attacker may control cannot be trusted.

### Device Key Rotation

- Rotation is started by an administrator (one device or all), never on a timer in the first release: keys do not expire and revocation is immediate, so scheduled rotation adds code without closing a gap.
- The poll answer tells the agent to rotate. The agent generates a new key, sends Rotate with the new key's hash on its current authenticated connection, and stores the new key next to the old one. The hub records it as the device's next key.
- The agent reconnects with the new key. On the first request with the next key, the hub makes it the current key and refuses the old key from then on. The agent deletes the old key.
- If the agent crashes in between, it tries the new key first and falls back to the old one only while the hub still accepts it.
- The hub keeps the first next key announced and refuses a different one until an administrator asks again, so a second holder of the current key cannot replace it.
- A device marked "key in use from two places" cannot rotate, and promotion never clears the mark: either copy could announce the next key and keep the identity. The administrator revokes the device and enrolls it again with a replacement token.

### Revocation

- Revoking sets the device to Revoked, refuses its key hash from then on, and closes the device's held long poll and open connections. The next request gets 403.
- The agent backs off on 401 and 403 as ADR-008 describes and logs the reason once an hour. It does not delete its key, so the owner can see why it stopped; `headquarter-agent enroll` with a new token creates a new key.
- A revoked or rejected key hash stays in the database and can never enroll again.

### Re-Enrollment

- A device that lost its key (factory reset, reflash, new disk) enrolls again with a new token. A new token creates a new device by default.
- To keep a device's history, the administrator creates the token with **Replaces device**. The replaced device may be active or revoked. After approval, the new key becomes the device's key, the old key and any announced next key are retired, a key conflict mark is cleared, and the history stays. Approval is required for replacement tokens regardless of the setting, because a replacement inherits an existing device's policy.
- On OpenWrt the packages keep the agent's state directory across `sysupgrade` (listed in `/lib/upgrade/keep.d`), so a normal upgrade does not need re-enrollment (#14, #23).

### Compromised Device

- The administrator revokes it. The key is useless elsewhere, and nothing else trusts it.
- A device can only report for itself and fetch its own commands; the hub derives the device from the key, never from a field in the body. It cannot read other devices' data.
- All device input is untrusted: size limits, rate limits and policy checks from ADR-008 apply, and the hub rejects fields the device's policy does not allow.
- **Clone detection.** If the same key holds connections from two source addresses at once, or alternates between them, the hub marks the device as "key in use from two places" and shows it to the administrator. This catches copied overlays, backups restored on another router, and stolen keys used while the real device is online.
- After a reflash, the device re-enrolls with a replacement token.

### Compromised Hub

A compromised hub controls what the agents it manages are asked to do, so the agent bounds it:

- **The device's local policy is the ceiling.** The hub can request only capabilities the device owner enabled in the agent's config file, with arguments the capability's own schema allows. The hub cannot widen the local policy (#21).
- **Read-only enrollment** means no write capability is enabled on the device, so a compromised hub can read consented telemetry and nothing more.
- **No shell, no arbitrary commands, no SSH keys** (#8). Commands are typed capability ids.
- **Updates are signed offline.** Agent updates (#31) must be verified by the agent against a release signing key that is not on the hub (signed in the release workflow, key held by the owner). A hub that could push unsigned binaries would own every device; this ADR makes signed updates a requirement for #31 and #23.
- The hub's database holds public keys and token hashes only, so a database leak does not let anyone impersonate a device or redeem a token.

### Entropy and Clocks on Routers

- **Keys are generated at enrollment on the device,** never at image build time and never by the hub. Images and packages carry no keys, so two routers flashed from one image do not share one.
- The agent uses the blocking `getrandom` call (through aws-lc-rs) and never reads `/dev/urandom` directly. If the kernel generator is not yet seeded, enrollment waits; the agent logs when the wait exceeds 5 seconds.
- **The device clock plays no part in trust.** Token expiry is judged by the hub; the pinned verifiers ignore certificate dates; device certificates carry fixed dates. A router that boots with a wrong date can enroll and connect at once. The clock only matters for sample times, which ADR-008 corrects with the measured offset. This replaces ADR-008's earlier note that TLS keeps failing until NTP syncs.

## Threat Model

| Threat | Mitigation | What remains |
| --- | --- | --- |
| Stolen enrollment token | Single use, 1 hour default expiry, platform binding, approval with fingerprint comparison on by default, token only as a hash on the hub, kept out of shell history and logs | With approval off, a thief who redeems the token first gets an Active device with the token's policy; the real device's "already used" error is the signal |
| Stolen device key (root on the device, or a backup) | Revocation, clone detection, listener bound to private ranges, key file `0600`; a device marked as a clone cannot rotate its key, and the first announced next key stands | Until noticed, the thief can send false telemetry and receive the device's commands; root on the device already owns the device itself. Clone detection is kept in memory, so it starts over when the hub restarts, and it cannot tell copies apart behind one NAT |
| Hub impersonation | Hub key pinned from the token; no names, no CA, no root store | If the hub's private key file leaks, an on-path attacker can impersonate the hub until an emergency rotation |
| Compromised hub | Local policy ceiling, read-only enrollment, typed commands, no shell, offline-signed updates, audit log | Within the local policy, a compromised hub can run every enabled capability on every device |
| Database leak | Public keys and token hashes only | Device inventory and telemetry are exposed; that is data protection (#22), not identity |
| Replay | TLS 1.3, no 0-RTT, no resumption, single-use tokens, command ids and expiry (ADR-008) | None known |
| Flooding by a malicious agent or a peer on the network | Per-key request limits checked before the body and the database, body limits and a request deadline (ADR-008), per-address (IPv6 /64) limits on handshakes and Enroll attempts, 1024 places for enrolled keys (4 for each) and 256 for other connections, which get 10 seconds each and lose the oldest place to a newer one, one held poll per device | A flood of TLS handshakes from many addresses costs CPU and can slow new connections; the default private-range binding keeps this to the LAN or VPN. Devices behind a TCP proxy share its address and budgets unless the proxy preserves client addresses or sends [PROXY v2 from a configured peer](../deployment-container.md#device-listener) |
| Admin and device credentials mixed up | Separate listeners, RSAuth bearer tokens ignored on the device listener, client certificates ignored on the admin API | None known |
| Weak entropy at boot | Blocking `getrandom`, keys made at enrollment rather than first boot | Not measured on MIPS routers (see Risks) |
| Wrong clock | Nothing in trust depends on the device clock | Sample times rely on ADR-008's offset correction |

## Consequences

### Positive

- One handshake proves both sides, and every later request on the keep-alive connection is authenticated with no extra bytes.
- No CA to run, no certificate renewal, no CRL or OCSP, no dates: the hub's database is the source of truth, and revocation is immediate.
- Works on routers with no real time clock and on hubs reached by IP address.
- A database leak does not expose device credentials.
- Ed25519 keys and signatures are small and cheap on MIPS; rustls 0.23.49 with aws-lc-rs verifies Ed25519 and ML-DSA, so a post-quantum signature can come later as a rotation.

### Negative

- Device TLS cannot be terminated by an ordinary HTTPS reverse proxy; operators who use one must forward the device port as raw TCP.
- The hub needs its own TLS accept loop that exposes the client certificate to handlers (tokio-rustls with hyper), not a stock axum server setup (#26).
- The agent must build a minimal X.509 certificate for its key. A fixed DER template for Ed25519 is about 300 bytes of code and data; a certificate crate would cost more (#27 measures).
- Approval on by default adds one click per device.
- Losing a hub key without a rotation window means re-enrolling every device.

### Neutral

- ADR-008's 45 second poll wait no longer depends on an HTTP proxy's read timeout when the device port is forwarded as TCP; the default stays.
- Devices with a TPM or secure element could keep their key in hardware later; the first release stores keys in files everywhere.
- Phones (a later phase) can use the same scheme, with the key in the platform keystore.

## Risks

- **Entropy on MIPS routers not measured.** Older reports describe `getrandom` waiting minutes at boot on some embedded boards. Linux 5.18 and later add a jitter-based seed that depends on a cycle counter, and OpenWrt 25.12 ships kernel 6.12, but how fast the generator seeds on ath79 and ramips boards was not measured. Generating the key at enrollment rather than first boot makes a long wait unlikely; #27 should measure it.
- **Client certificate support in the hub's stack.** rustls exposes a custom `ClientCertVerifier` and the peer certificates after the handshake; wiring them into axum handlers through a custom accept loop was not built here.
- **TCP passthrough for every proxy was not tested.** nginx `stream` and HAProxy `mode tcp` are documented features; Caddy needs a third-party layer 4 module. Not verified in this research.
- **Clone detection may flag legitimate roaming** (a laptop moving between networks while an old connection lingers). The hub should mark, not revoke, and the threshold needs tuning in #26.
- **A minimal hand-built certificate must be correct DER.** Tests in #27 must parse it with the same webpki code the hub uses.
- **Hub key file handling** (setup, backup, permissions in the container image) belongs to #26 and #32 and was not designed here.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Signed requests over ordinary TLS (HTTP Message Signatures, RFC 9421, or a custom scheme) | Works through HTTP proxies, but needs request canonicalization, body digests and a timestamp or nonce replay window that depends on the device clock; more custom code on both sides for the same guarantee mTLS gives per connection |
| Hub-issued bearer secret per device | Simplest, and hashed storage protects a database leak, but the secret travels in every request, is exposed to any TLS terminator and to logging mistakes, and proves nothing about possession of a key |
| Hub-run CA issuing device certificates (kubelet-style signing requests) | A CA key to protect, expiry and renewal that depend on clocks, and revocation lists, when the hub is the only verifier and already checks its database on every request |
| Raw public keys (RFC 7250) instead of self-signed certificates | rustls 0.23.49 supports them on both sides and they would drop the certificate builder, but curl, Bruno and most test tooling cannot present them; self-signed certificates carry the same key with ordinary tools. Worth revisiting if the certificate costs measurable size |
| Public CA certificate for the hub and a root store on the agent | Internal hubs often have no public name, the agent ships no root store (ADR-007), and date checks fail on routers with wrong clocks |
| Trust on first use of the hub key | The first connection can be intercepted; carrying the pin in the token costs 43 characters |
| Reusable or shared enrollment secret | One leak enrolls any number of devices and cannot be tied to one device's settings |
| Device-code flow (device shows a code, administrator types it in the portal) | Still needs the hub pin on the device first; a good fit for phones in a later phase, not for headless routers |
| Commands signed end to end by an administrator's key | Would bound a compromised hub further, but needs key handling in every client and a second signature check on the agent; recorded as a later hardening option |
| Post-quantum (ML-DSA) device keys now | Authentication is not exposed to harvest-now-decrypt-later; ML-DSA keys and signatures are many times larger and signing on MIPS was not measured. The stored algorithm lets a rotation switch later |
| Hardware-backed keys (TPM, secure element) | Not available on the target routers; optional later for Linux hosts with a TPM |

## References

- Issue #20 and the issues that build on it: #6, #8, #14, #21, #23, #24, #25, #26, #27, #31, #32
- [ADR-005](./005-authentication-with-rsauth.md), [ADR-006](./006-shared-device-component-with-ztnet.md), [ADR-007](./007-agent-language-and-footprint.md), [ADR-008](./008-agent-transport-and-wire-protocol.md)
- [RFC 7469](https://www.rfc-editor.org/rfc/rfc7469), public key pins over the Subject Public Key Info
- [RFC 7250](https://www.rfc-editor.org/rfc/rfc7250), raw public keys in TLS
- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280), section 4.1.2.5, the 99991231235959Z "no expiry" value
- [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421), HTTP Message Signatures
- [kubeadm join](https://kubernetes.io/docs/reference/setup-tools/kubeadm/kubeadm-join/), bootstrap tokens and `--discovery-token-ca-cert-hash`
- [rustls](https://docs.rs/rustls/0.23.49/rustls/) 0.23.49 source: `ClientCertVerifier`, raw public key resolvers, Ed25519 and ML-DSA in the aws-lc-rs provider
- [Rustls 0.23.44 enables ML-DSA certificates by default](https://phoronix.com/news/Rustls-0.23.44-Released) (secondary source)
- [OpenWrt 25.12](https://openwrt.org/releases/25.12/start) release notes (kernel 6.12)
- [OpenWrt forum on `sysfixtime`](https://forum.openwrt.org/t/time-setting-upon-reboot-without-hardware-clock/86338), boot time on devices without a real time clock
- [getrandom boot stalls on embedded boards](https://lkml.iu.edu/1812.1/05212.html) (kernel mailing list, 2018)
