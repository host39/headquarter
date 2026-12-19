# Headquarter Agent

`headquarter-agent` is the device agent's core, shared by every platform: config, enrollment, identity, the hub connection, scheduling and the consent filter. Capability modules plug into it behind Cargo features. It follows [ADR-007](../../docs/adr/007-agent-language-and-footprint.md) (one blocking thread, no async runtime, rustls on aws-lc-rs), [ADR-008](../../docs/adr/008-agent-transport-and-wire-protocol.md) (long poll over one kept-alive HTTPS connection), [ADR-009](../../docs/adr/009-device-enrollment-identity-and-trust.md) (Ed25519 identity, pinned hub key) and [ADR-010](../../docs/adr/010-consent-and-permission-model.md) (the config is the ceiling). Messages come from [`headquarter-protocol`](../../packages/protocol/README.md).

## Commands

```text
headquarter-agent [--config <path>] [run]
headquarter-agent [--config <path>] enroll [--token-file <path>]
headquarter-agent [--config <path>] status
headquarter-agent --version
```

- `enroll` reads the token from `--token-file` or from standard input, so it stays out of shell history and process lists. It generates a new key, connects to the hub only if the hub's key matches the pin inside the token, and prints the device id, the key fingerprint to compare in the portal, and the state. The token file is deleted once the hub accepted it.
- `run` (the default) is the service: it polls, reports and runs commands until it is stopped.
- `status` prints the device id, key fingerprint, hub, settings version and report interval.

The config path defaults to `/etc/headquarter-agent/config.json`. Logs go to standard error as `LEVEL key field=value` lines; systemd and procd add the time. Secrets (the token secret, private keys) are never logged.

## Config File

JSON, owned by root, mode `0600`. Only `hub` is required. Unknown keys and unknown field or capability ids are refused, so a typo cannot widen or silently narrow the policy.

```json
{
  "hub": "192.168.1.10:3443",
  "source": "192.168.1.20",
  "interface": "wg0",
  "state": "/var/lib/headquarter-agent",
  "interval": 900,
  "fields": ["device.hostname", "device.uptime"],
  "capabilities": [],
  "read_only": false,
  "buffer": 1048576,
  "log": "info"
}
```

| Key | Default | Meaning |
| --- | --- | --- |
| `hub` | required | The hub's device listener, `host:port` (an `https://` prefix is accepted). A name is resolved on every connect |
| `source` | none | Local address the connection leaves from |
| `interface` | none | Interface the connection leaves through (`SO_BINDTODEVICE`, needs `CAP_NET_RAW`) |
| `state` | `/var/lib/headquarter-agent` | State directory, created with mode `0700` |
| `interval` | none | Shortest report interval in seconds this device accepts (60 to 86400); a longer interval set by the owner applies as set |
| `fields` | every field of the platform | Fields this device allows (the device policy) |
| `capabilities` | none | Write capabilities this device allows |
| `read_only` | `false` | No capability runs, whatever `capabilities` lists |
| `buffer` | 64 KiB on OpenWrt, 1 MiB elsewhere | Offline buffer cap in bytes (at least 4096) |
| `log` | `info` | `error`, `warn`, `info` or `debug` |

The device policy sent to the hub is what the config allows and the build can serve: a field no compiled module collects, or a capability no compiled module carries out, is left out, so the portal never offers a switch the device cannot honour.

## State Directory

| File | Content |
| --- | --- |
| `key.der` | The device's Ed25519 private key (PKCS#8), mode `0600` |
| `key.next.der` | The next key during a rotation, until the hub accepts it |
| `state.json` | Device id, accepted hub key pins, and the last settings with the owner policy |

Files are replaced by writing a temporary file and renaming it, so a crash leaves the old or the new content. On OpenWrt the package keeps this directory across `sysupgrade` (#14).

## How It Works

- **Enrollment.** The key comes from the OS random generator (blocking `getrandom`; a wait over 5 seconds is logged as `agent.key.entropy-slow`). The certificate is self-signed with fixed dates, built from the shared DER layout in `headquarter_protocol::certificate`. The new key replaces the old one only after the hub answered.
- **Connection.** TLS 1.3 only, `X25519MLKEM768` offered first, no session resumption, no SNI. The hub is accepted only when the SHA-256 of its key is in the pin list; names and dates are ignored. One connection is kept open and reused.
- **Loop.** Each turn fetches settings when the poll answer says they changed, sends Capabilities once per run after the device is Active, collects a sample when one is due, sends results and buffered samples, then long polls. The poll asks the hub to wait no longer than the time to the next report (the optional `wait` in `Poll`), so the single thread sleeps in a socket read between reports and commands and keeps no timer of its own. A hub wait of 0 turns this into plain periodic polling.
- **Consent filter.** Collectors are asked only for fields in the intersection of the device policy and the owner policy the agent last received; nothing is collected before it has one, and values outside the intersection are dropped again before buffering. Commands are refused with `read_only`, `policy.device_off`, `policy.owner_off`, `unsupported` or `invalid`, checked when each command runs. A repeated command id is ignored.
- **Offline buffer.** Samples wait in memory up to the cap, oldest dropped first, and go out oldest first in batches gzipped above 1 KiB. A sample batch the hub rejects with 400 or 413 is dropped.
- **Failures.** Network and server failures back off exponentially with full jitter from 5 seconds to 5 minutes. A closed kept-alive connection is retried at once on a new one. 401, 403 and 426 back off up to 1 hour and are logged once an hour. 429 and 503 honour `Retry-After`.
- **Rotation.** When the poll answer asks for it, the agent generates the next key, sends Rotate on the current connection, and reconnects with the next key. The first answer to the next key makes it the device key; a 401 to it means the hub never recorded it, and the agent goes back to the current key. Hub key rotation arrives as new pins in Settings.

## Capability Modules

A module implements `Collector` (reads catalog fields) or `Actuator` (carries out one write capability) and is registered in `Modules::builtin` behind its Cargo feature. The core calls a collector only with fields the effective policy allows and an actuator only with a validated action both policies permit.

| Feature | Module | Fields or capabilities |
| --- | --- | --- |
| `device` (default) | `modules::device` | `device.hostname`, `device.kernel`, `device.uptime` from `/proc` |

The Linux collectors (#28), the OpenWrt modules (#14, #30) and `agent.update` (#31) add their own modules.

## Measurements

Measured on 2026-12-19 in a Linux container (gVisor) on x86_64 against the hub's real device listener with the default 45 second wait and 15 minute interval, after enrollment and approval:

| Measure | Result |
| --- | --- |
| Threads | 1 |
| Voluntary context switches in 120 seconds idle | 6 (about three per minute: the poll every 45 seconds) |
| CPU time over the first 135 seconds | 20 ms |
| Peak RSS (`VmHWM`) | 5.2 MiB |
| Binary, default release profile (glibc, stripped) | 4.4 MB, 1.24 MiB with `xz -9e` |
| Binary, `opt-level = "z"`, LTO, one codegen unit, `panic = "abort"` (glibc, stripped) | 2.2 MB, 747 KiB with `xz -9e` |

Not measured here: static musl builds with the size-optimized standard library and the router targets, which ADR-007 measured at about 1.8 MiB RSS for the spike; building and size-checking those is #29, and measuring on real routers (including boot entropy waits on MIPS) is #14. The context switch count under gVisor is a weak signal.

## Tests

`cargo test -p headquarter-agent` runs the unit tests and `tests/hub.rs`, which starts the hub's real device listener on in-memory services and drives the agent through enrollment (a wrong pin first), approval, a report, a hub restart on the same port, a device key rotation, and revocation.
