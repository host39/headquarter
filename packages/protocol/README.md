# Headquarter Protocol

`headquarter-protocol` is the wire protocol between the Headquarter agent and the hub. Both sides compile against the same types, so a message the agent writes is a message the hub reads. It follows [ADR-008](../../docs/adr/008-agent-transport-and-wire-protocol.md) (transport and messages), [ADR-009](../../docs/adr/009-device-enrollment-identity-and-trust.md) (tokens and keys) and [ADR-010](../../docs/adr/010-consent-and-permission-model.md) (catalog and policy).

The crate does no IO and reads no clock or random generator: callers pass times and random bytes in. Its dependencies are serde, serde_json, base64, uuid, thiserror and minisign-verify (release signatures, pure Rust), and it builds for the hub and for every agent target of [ADR-007](../../docs/adr/007-agent-language-and-footprint.md), MIPS musl included (`pnpm boundaries` keeps runtime, HTTP, TLS and database crates out). It has no Cargo features: the agent's size comes from its own capability modules (#27), and LTO drops whatever part of the catalog an agent never uses.

## Routes and Messages

Every route is a `POST` under `/agent/v1` on the device listener, with a JSON body and a JSON answer (`paths`). Each request carries `sent`, the agent clock in Unix milliseconds.

| Route | Request | Answer |
| --- | --- | --- |
| `/agent/v1/enroll` | `Enroll`: token id and secret, platform, hostname, agent version, supported capabilities, device policy | `Enrolled`: device id, state, settings |
| `/agent/v1/poll` | `Poll`: settings version held, and optionally a shorter `wait` when the agent's next report is due first | `PollAnswer`: state, current settings version, up to 16 commands |
| `/agent/v1/settings` | none | `Settings`: version, report interval, wait (0 for a phone, which polls once per report), owner policy, hub key pins |
| `/agent/v1/capabilities` | `Capabilities`: agent version, supported capabilities, device policy, and on Android the background limits (App Standby bucket, battery exemption) | 204 |
| `/agent/v1/reports` | `Report`: samples, each a time and values by field id | 204 |
| `/agent/v1/results` | `Results`: one `CommandResult` per command (Applied, Failed with a reason, Refused with a reason id) | 204 |
| `/agent/v1/logs` | `Logs`: up to 2048 lines, oldest first, and `dropped`, the lines the agent's buffer lost since its last batch (#52) | 204 |

A request for another protocol version gets 426 with `VersionMismatch { version }`.

`/agent/update` stays outside the versioned prefix, so an agent of any protocol version can fetch the release that speaks the hub's: `Download { version, file }` answers the bytes of `release.json`, `release.json.minisig` or an artifact of a release on the hub (up to `ARTIFACT_BYTES`).

## Releases

`release` reads the signed release manifest of [ADR-012](../../docs/adr/012-agent-packaging-signing-and-updates.md). `Keys::builtin` holds the minisign public keys compiled in from `release.pub` (empty until the owner adds the release key, so nothing verifies); `Keys::verify` checks `release.json` against `release.json.minisig` (Ed25519 or the post-quantum SLH-DSA keys of minisign 0.12, never legacy signatures) and then the manifest: name, semantic version, safe unique file names, SHA-256 and size of each artifact. Artifact kinds (`Package`) are `tarball`, `deb`, `apk` (OpenWrt), `android` (one APK per ABI: `arm64-v8a`, `armeabi-v7a`, `x86_64` in `arch`), `exe` (Windows, `x64` or `arm64`) and `pkg` (macOS, `x86_64` or `arm64`). `newer` compares versions by semver precedence. The hub and the agent both use it.

`limits` holds the shared numbers: body sizes, the gzip threshold, poll answer size, wait and interval bounds.

## Versioning and Unknown Data

- `VERSION` is the `N` in `/agent/v{N}`. The hub serves exactly one version; before 1.0.0 there is no older version to keep.
- Unknown JSON fields are ignored on both sides, so adding an optional field keeps `N`.
- Catalog field ids and capability ids a build does not know are skipped: in policy lists, in supported capability lists and in report values (whatever the value's shape). Adding a field or a capability therefore keeps `N`.
- A command with a capability the agent does not know, or that its platform lacks, is answered `Refused` with `unsupported`; bad arguments get `invalid`.
- A known field with a value of the wrong shape fails the whole report, and unknown `State`, `Outcome` or `Refusal` values fail their message. Adding one of those, or removing or changing anything, bumps `N`.

## Field Catalog

`Platform` is `linux`, `openwrt`, `android`, `windows` or `macos`. Enrollment tokens bind a device to one, and a field or capability exists only on the platforms listed for it; elsewhere the hub shows it as Not Supported. A phone does not long poll (`Platform::long_polls`): its agent runs as a periodic job, so the hub sends it a wait of 0 and counts it Online for twice its report interval plus 15 seconds.

Each `FieldId` has a category, a class, a kind with its unit, whether the hub may keep history, and the platforms it exists on (`FieldId::field`). `Value::check` validates a value against it. Standard fields start shared; Personal fields start shared only when the owner created the enrollment token (`Class::shared_by_default`).

| Id | Kind | Class | History | Platforms |
| --- | --- | --- | --- | --- |
| `device.hostname`, `device.os`, `device.kernel`, `device.model` | Text | Standard | No | All |
| `device.uptime` | Number, seconds | Standard | No | All |
| `device.lock` | Text: `Secured` or `Not Secured` | Standard | No | Android |
| `health.cpu` | Number, percent | Standard | Yes | All but Android |
| `health.memory`, `health.battery` | Number, percent | Standard | Yes | All |
| `health.load` | Number, load average | Standard | Yes | Linux, OpenWrt, macOS |
| `health.load5` | Number, load average over 5 minutes | Standard | No | Linux, OpenWrt |
| `health.swap` | Number, percent | Standard | Yes | Linux, OpenWrt |
| `health.disk` | Percent per mount | Standard | Yes | All |
| `health.inodes` | Percent per mount | Standard | No | Linux, OpenWrt |
| `health.smart` | Records: disk, model, health, problem | Standard | No | Linux |
| `health.temperature` | Celsius per sensor | Standard | Yes | Linux, OpenWrt, Android |
| `net.addresses` | Records: interface, address, kind | Standard | No | All |
| `net.dns` | List | Standard | No | All |
| `net.tailnet` | Records: state, name, version, exit, exit_state, health (one row) | Standard | No | Linux, OpenWrt |
| `apps.host39` | Records: name, version | Standard | No | All |
| `containers.list` | Records: engine, name, image, state, health, restarts, app | Personal | No | Linux |
| `services.list` | Records: name, state, restarts for failed or restarted services. User units add manager (`user:<uid>`). Coverage records have manager and state (`observed` or `unavailable`) with no name | Personal | No | Linux |
| `router.hosts` | Records: name, address | Personal | No | OpenWrt |
| `router.routes` | Records: target, gateway, interface | Personal | No | OpenWrt |
| `router.leases` | Records: address, mac, hostname | Personal | No | OpenWrt |
| `router.peers` | Records: interface, key, endpoint, handshake | Personal | No | OpenWrt |
| `router.firewall` | Records: zone, input, output, forward | Personal | No | OpenWrt |
| `logs.journal`, `logs.docker`, `logs.podman` | Lines (sent through `/agent/v1/logs`, never in a report) | Personal | No | Linux |
| `logs.logread` | Lines | Personal | No | OpenWrt |

Fields where a device lacks the hardware (battery, temperature) are simply not reported. Apps on Android cannot read a system-wide CPU or load source, so those fields are Not Supported there ([ADR-013](../../docs/adr/013-android-agent-without-ui.md)); Windows has no load average ([ADR-017](../../docs/adr/017-windows-agent.md)). Neither Windows nor macOS gives programs its temperatures ([ADR-018](../../docs/adr/018-macos-agent.md)). Anything without an id, such as location, call logs or file contents, cannot be sent; location would need an ADR change first (ADR-010).

## Logs

A `Line` has a time (agent clock, Unix milliseconds), a `Level` (`debug`, `info`, `warning`, `error`), a `Source` (`journal`, `docker`, `podman`, `logread` or `file`), a name (journal identifier, container, program or the file's resolved path), the message (at most `LINE_BYTES`, cut by `Line::clean`), up to `LINE_EXTRAS` extra fields such as `pid` or `app`, and for a file the `path` pattern that admitted it. The owner policy adds `levels` (a minimum per log field; left out means `info`) and `paths` (file patterns the owner shares, each with its minimum); the device policy adds `paths`, the patterns the agent's config allows. `effective` keeps the levels of effective fields and the paths both list. `logs::pattern` checks a pattern (absolute, no `.` or `..`, at most `MAX_PATHS` per device) and `logs::matches` matches a resolved path, `*` and `?` within one component. Android and Windows allow no paths.

## Capabilities and Commands

| Id | Arguments | Platforms |
| --- | --- | --- |
| `agent.update` | `version`: the release the signed manifest must name | All |
| `dns.servers` | `servers`: up to 8 addresses; empty goes back to the uplink's servers | OpenWrt |
| `hosts.entries` | One change: `put` a name and address, or `remove` a name | OpenWrt |
| `routes.static` | One change: `put` a target network, gateway and optional interface, or `remove` a target | OpenWrt |
| `tailnet.refresh` | None (`{}`): a router with ZTNET reads the tailnet's device names for the LAN now | OpenWrt |

The hub builds a `Command` from an `Action`. The agent calls `Command::action` for the typed, validated action, then `DevicePolicy::permit` with the owner policy, which refuses in the order `read_only`, `policy.device_off`, `policy.owner_off`. `DevicePolicy::effective` gives the intersection of both layers that decides what the agent collects. A device policy also lists `unavailable` fields: allowed by the device but with no source on it (no battery, no sensors), so the hub shows them as Unavailable instead of a guessed value; a field is never in both lists.

## Tokens and Keys

`Token` parses and prints `hq1.<id>.<secret>.<hub-pin>` (9, 16 and 32 bytes in unpadded base64url). `Debug` never prints the secret. `certificate` builds the self-signed Ed25519 certificate both sides present (fixed dates, signed by the caller's crypto library) and gives the Subject Public Key Info whose SHA-256 is the `KeyHash`. `KeyHash` is the SHA-256 of a public key's Subject Public Key Info; `KeyHash::fingerprint` gives the first 100 bits in base32 as five groups of four characters (`ABCD-EFGH-IJKL-MNOP-QRST`), the string the agent prints and the portal shows for approval.

## Tests

`cargo test -p headquarter-protocol` (part of `make check`) round-trips every message, checks the JSON shapes, the versioned routes, unknown fields and ids, the catalog, policy intersection, token parsing and argument validation.
