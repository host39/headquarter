# ADR-008: Agent Transport and Wire Protocol

## Status

Accepted (recommended default from the #19 research; the owner may still change it)

## Context

Agents run on Linux servers and OpenWrt routers as one small Rust binary with no async runtime ([ADR-007](./007-agent-language-and-footprint.md)). The hub is self-hosted on the lab's main server, often behind a reverse proxy, and its device listener binds to private address ranges by default (#26). Devices sit behind NAT, on Wi-Fi or slow uplinks, and reboot without warning. The requirements ask us to compare push and central polling, keep idle cost near zero, let the owner set the report cadence, and show whether an approved change took effect (#8).

Issue #19 asks who connects, how commands reach the device, the encoding, the message set, cadence and online rules, offline behaviour, and limits, so that #25 can be built without further decisions. Device identity, enrollment and revocation belong to #20; the field catalog and the permission model belong to #21. This ADR leaves both open and works with either outcome of #20 (mutual TLS or signed requests over TLS).

## Decision

### Transport

- **The agent always dials out.** The hub never connects to a device, and the agent opens no listening port. This works behind NAT and keeps the device's attack surface to one outbound connection.
- **HTTPS, HTTP/1.1, TLS 1.3 only**, on rustls with aws-lc-rs and hybrid post-quantum key exchange as ADR-007 decides. The agent keeps one connection open with HTTP keep-alive and reuses it for every request; it reconnects only when the connection drops. No HTTP/2, WebSocket, MQTT, gRPC or QUIC in the first release.
- **Commands arrive by long polling, and the long poll is the heartbeat.** The agent keeps one request outstanding to the hub's poll endpoint with a wait time. The hub answers at once when a command or a settings change is pending, and otherwise answers empty when the wait ends. The agent then sends anything due (reports, results) and polls again. While a device is connected, an approved change reaches it within the network round trip; there is no separate heartbeat message.
- **One loop, one thread.** The agent sets each poll's wait to the smaller of the hub's wait time and the time until its next report is due, so a single blocking loop handles reports, commands and settings without a second thread.
- **Default wait 45 seconds,** a hub setting. It stays below the 60 second read timeout that nginx and many other reverse proxies use by default, so the poll works behind an unchanged proxy. Operators who raise the proxy timeout can raise the wait. A wait of 0 turns the loop into plain periodic polling for devices that must save power (phones in a later phase).
- **A small HTTP client of our own.** The agent writes requests by hand on the rustls stream and parses responses with `Content-Length` or chunked bodies (a proxy may rechunk). No HTTP client crate, in line with ADR-007's spike.

### Encoding

- **JSON** for every body, the same serde types on both sides from the protocol crate (#25), and the same JSON the hub's OpenAPI, Bruno tests and contracts already use.
- **gzip** (`Content-Encoding: gzip`) on any request body over 1 KiB, mainly report batches after an outage and log batches (#36). The hub decompresses. Single reports stay uncompressed, because they are a few hundred bytes and the gain is small.
- Field names stay short and stable; field values come from the catalog in #21 as ids, not free text.

### Message Set

All device routes live under one versioned prefix, `/agent/v{N}`, on the device listener (#26). The names below are the contract for #25; exact paths and types are #25's job.

| Message | Direction | Purpose |
| --- | --- | --- |
| Enroll | Agent to hub, once | Enrollment token, device public key, platform, agent version, protocol version, capability list; the hub returns the device id and its settings (#20 decides the credentials) |
| Poll | Agent to hub, continuous | Long poll and heartbeat. Carries the settings version the agent holds. The answer is empty, or lists pending commands and says when settings changed |
| Settings | Agent to hub, when told | Fetches report interval, wait time, and the hub-side policy view (#21) |
| Capabilities | Agent to hub | Capability list and the agent's local policy summary, sent after enroll, after start, and whenever they change |
| Report | Agent to hub | A batch of one or more samples, each with its sample time, holding only fields the local policy allows |
| Command | Hub to agent, in a poll answer | Command id, capability id, arguments, expiry |
| Result | Agent to hub | Command id, outcome (Applied, Failed, Refused) and reason |
| Logs | Agent to hub | Log line batches, added with #36; same batching, compression and buffer rules as reports |

### Commands

- The hub queues a command only after its own permission check (#8, #21) and records it in the audit log.
- **A command is handed out at most once.** The hub marks it Sent when a poll answer carries it and never resends it on its own. The agent always answers with a Result: Applied, Failed with the reason, or Refused when its local policy does not allow the capability. A Sent command with no result by its expiry shows as No Result, and an administrator can send it again. This avoids applying a router change twice after a lost answer.
- Commands that wait for an offline device or for the owner expire after 1 hour, counted again from the approval, and show as Expired.
- Everything that allowed a command is checked again when it is handed out or approved: its end time, that its sender is still an administrator, and Ask Me. An administrator or the owner can cancel one that was not sent yet.
- An enrollment token made without approval needs it after all once its maker is no longer an administrator.
- The agent remembers the ids of commands it ran since it started, and ignores a repeated id.

### Cadence, Online and Stale

- **Report interval** is set by the device owner (15 and 60 minutes were the examples; default 15 minutes), never shorter than 1 minute.
- **Last seen** is the hub's receive time of the device's latest authenticated request of any kind.
- **Online** means last seen within twice the wait time plus 15 seconds (105 seconds at the default). Otherwise the device is **Offline** and shows its last seen time.
- **Stale** applies to a field, not the device. A field value is stale when its latest sample is older than twice the report interval, so a connected device that stopped reporting a field shows that field as stale.
- **Jitter.** The agent adds a random delay of up to 10% to each report time and spreads its first report after start, so routers that reboot together do not report together.

### Clock Skew

- Every request carries the agent's send time. The hub records the offset between that and its own receive time, uses its own clock for last seen, and shifts sample times by the offset when it exceeds 5 seconds. The device page can show the offset.
- Routers without a real time clock can start with a wrong date. TLS does not depend on the device clock: the agent pins the hub's key and ignores certificate dates ([ADR-009](./009-device-enrollment-identity-and-trust.md)).

### Reconnect and Backoff

- After a failed request or a dropped connection the agent waits with exponential backoff and full jitter, starting at 5 seconds and capped at 5 minutes, and resets after a success.
- It honours `Retry-After` on 429 and 503.
- A rejected credential (401 or 403, for example a revoked device) backs off to a 1 hour cap and logs the reason once per hour; it does not hammer the hub.

### Offline Buffer

- Samples and command results that cannot be sent wait in a bounded buffer in memory. When it is full, the oldest samples are dropped first; results are dropped last. Default caps are 64 KiB on OpenWrt and 1 MiB on Linux, set in the agent's config file. The buffer is not written to flash in the first release, so a reboot during an outage loses it.
- On reconnect the agent sends buffered samples in batches, oldest first, compressed.
- Log buffers (#36, #52) follow the same rules with their own cap.

### Limits

- Request bodies are at most 256 KiB as sent and 1 MiB after decompression; the hub rejects larger ones with 413 and stops decompressing at the limit.
- A poll answer carries at most 16 commands and 64 KiB.
- Per device, the hub allows one outstanding poll (a new poll ends the older one). Per client key, enrolled or not, it keeps a token bucket of 60 requests per minute, the poll included, checked before it reads the body or the database; above it the hub answers 429 with `Retry-After`.
- A request must finish, body included, within the poll wait plus 30 seconds; a slower one gets 408. The listener holds at most 1024 connections of enrolled keys, 4 for each. Other connections share 256 places for 10 seconds each, and a newer one takes the oldest. It keys handshake and enroll budgets by IPv4 address or IPv6 /64.
- A results message carries at most 256 results.
- The hub rejects a report field the device's policy does not allow (#26, #21).

### Versioning and Schema Evolution

- The protocol version `N` in the path is one integer. The hub serves exactly one version. A request for another version gets 426 with the version the hub speaks, and the device shows Needs Update.
- Adding an optional field does not change `N`; both sides ignore unknown JSON fields. Removing or changing the meaning of a field, a message or a route bumps `N`. Before 1.0.0 the hub keeps no older version.
- The agent update check (#31) must not depend on `N`, so an agent left behind by a hub upgrade can still update itself. #31 and #23 own that endpoint.

## Measurements

Measured on 2026-12-19 in a Linux container with the ADR-007 spike agent and new variants of it (source in the project's spike archive). Every variant uses rustls with ring and a stock standard library on `x86_64-unknown-linux-musl` (Rust 1.97.0), so the numbers are for comparing variants; ADR-007 has the absolute sizes per target with the small standard library. Each variant delivered reports over TLS 1.3 to a local server through a byte counting proxy: Python's HTTPS server, a Python `websockets` 17.4 server, and Mosquitto 2.0.18. The test certificate is a P-256 leaf signed by a P-256 CA.

### Binary Size and Memory

Stripped size / `xz -9e` in KiB; peak RSS after the first report; threads while idle.

| Variant | Size | Peak RSS | Threads |
| --- | --- | --- | --- |
| HTTPS, hand-written request, JSON (baseline) | 1380 / 640 | 1340 KiB | 1 |
| Baseline without serde_json (hand-written config and JSON) | 1360 / 632 | 1328 KiB | 1 |
| Baseline with CBOR reports (minicbor-serde 0.6) | 1384 / 640 | 1312 KiB | 1 |
| Baseline with deflate on the body (miniz_oxide 0.8) | 1404 / 648 | 1392 KiB | 1 |
| Baseline with ureq instead of the hand-written request | 1652 / 740 | not run | not run |
| WebSocket (tungstenite 0.28, blocking, no default features) | 1504 / 688 | 1536 KiB | 1 |
| MQTT (rumqttc 0.25.1 blocking client, rustls) | 1588 / 718 | 1544 KiB | 2 |

### Bytes on the Wire

Bytes counted between agent and server for a 251 byte JSON report (about 178 bytes as CBOR, 174 bytes deflated).

| Variant | First report, up / down | Each later report, up / down |
| --- | --- | --- |
| HTTPS, new connection per report | 1055 / 1574 | about 1020 / 680 |
| WebSocket on one open connection | 1107 / 1675 | about 280 / 38 |
| MQTT on one open connection | 766 / 1483 | about 290 / 26 |

The local test server supported only classical key exchange. With `X25519MLKEM768` every new TLS handshake adds 1184 bytes up and 1088 bytes down over X25519 (client share 1216 bytes, server share 1120 bytes, per the IETF draft). A request on an open keep-alive connection costs the same as a WebSocket frame plus HTTP headers, a few hundred bytes.

### What the Numbers Mean

- Encoding barely matters. serde_json costs about 8 KiB compressed in the binary, and CBOR saves about 70 bytes per report, which disappears next to TLS and HTTP overhead. JSON keeps the tooling the hub already has.
- Connection reuse matters. A new post-quantum handshake per report costs about 4 to 5 KB; a request on an open connection costs a few hundred bytes. Keeping the poll connection open is what makes long polling cheap on slow links.
- A WebSocket adds about 48 KiB compressed and MQTT about 78 KiB (it pulls in Tokio and a second thread) over the baseline, for the same bytes per message as a request on an open connection.
- gzip costs about 8 KiB compressed in the binary and only pays off for batches, which is why only bodies over 1 KiB use it.

## Consequences

### Positive

- One protocol (HTTPS) and one small client on the agent; the hub needs only axum routes, no broker or extra listener type.
- Commands arrive within a round trip while a device is connected, without a separate push channel.
- The poll doubles as the heartbeat, so online state needs no extra message.
- Works behind NAT and behind an unchanged reverse proxy.
- JSON bodies are readable in logs and Bruno tests and share types with the OpenAPI contracts.

### Negative

- A connected device makes one request every 45 seconds even when nothing happens, about 1,900 a day and roughly 1 MB of traffic on an open connection. That is fine on mains power but not for phones, which will use a wait of 0 and a longer interval in a later phase.
- The hub holds one open request per connected device. For a homelab of tens or hundreds of devices on Tokio this is small, but it is per-process state: a hub split across several processes would need a shared notification path.
- Commands are at most once, so a lost answer leaves No Result and needs a person to resend.
- The memory-only buffer loses unsent samples when a device reboots during an outage.

### Neutral

- Device credentials (#20) ride on this transport unchanged, whether they are client certificates or signed requests.
- The update channel (#31) stays outside the versioned prefix.

## Risks

- **Proxies and middleboxes.** Some proxies buffer or cut long requests below 60 seconds. The wait is a hub setting so operators can lower it; the default was chosen from nginx's documented default, not tested against Caddy, Traefik or HAProxy defaults.
- **NAT timeouts.** OpenWrt sets `nf_conntrack_tcp_timeout_established` to 7440 seconds, far above the 45 second poll, so the router's own NAT is safe. Carrier NAT and other routers were not measured.
- **Post-quantum handshake not measured on the wire.** The local server offered only classical groups; the post-quantum figures come from the key share sizes in the draft, not from a capture.
- **Not measured on routers.** Size and memory were measured on x86_64 only. ADR-007 shows MIPS and armv7 binaries compress to about the same size or smaller; the deltas here are expected to scale the same way, but this was not checked.
- **QUIC, gRPC and server-sent events were not built.** Their rejection rests on their dependencies and on reasoning, not on a measured binary.
- **Clock on routers without a real time clock.** Resolved by [ADR-009](./009-device-enrollment-identity-and-trust.md): the pinned verifiers ignore certificate dates, so only sample times depend on the clock.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Hub dials in to the device | Needs an open port and a listener on every device, fails behind NAT, and widens the attack surface |
| Plain periodic polling only | Command latency equals the poll interval; kept as the wait 0 mode for power-saving devices |
| Separate heartbeat plus a command channel | Two messages for one job; the long poll already proves the device is alive |
| WebSocket | Same latency and bytes as a long poll on an open connection, but about 48 KiB more on the agent, a second framing protocol with its own ping, close and proxy rules, and a stateful socket per device on the hub; worth revisiting if a use needs a stream |
| MQTT | Needs a broker to run, secure and give per-device rules, or a broker inside the hub; the Rust client pulls in Tokio and a second thread; permissions and audit live in the API, not in topics |
| gRPC | tonic depends on Tokio, hyper and HTTP/2; much larger than the agent itself and needs proxy configuration for HTTP/2 |
| QUIC | quinn needs an async runtime (Tokio by default); UDP NAT state on OpenWrt lasts 60 to 180 seconds, so an idle QUIC connection needs frequent keepalives; UDP is blocked more often than TCP 443 |
| Server-sent events | One-way push over HTTP that still needs a second request path for uploads and streaming parsing; a long poll is simpler for a blocking client |
| CBOR | Saves about 70 bytes per report; loses readable bodies and the JSON tooling the hub already uses |
| At-least-once commands | Needs the agent to store run ids across reboots on flash to avoid running a router change twice |

## References

- Issue #19 and the issues that build on it: #8, #20, #21, #25, #26, #27, #31, #36, #52
- [ADR-006](./006-shared-device-component-with-ztnet.md), shared device component with ZTNET
- [ADR-007](./007-agent-language-and-footprint.md), agent language and router footprint
- [Multi-node architecture](../multi-node-architecture.md), connection direction and offline behaviour
- [OpenWrt conntrack defaults](https://github.com/openwrt/openwrt/blob/main/package/kernel/linux/files/sysctl-nf-conntrack.conf)
- [nginx WebSocket proxying](https://nginx.org/en/docs/http/websocket.html), the 60 second `proxy_read_timeout` default
- [Hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/), key share sizes
- [RFC 7857](https://www.rfc-editor.org/rfc/rfc7857), NAT behavioural requirements
- [quinn](https://crates.io/crates/quinn), [tonic](https://crates.io/crates/tonic), [rumqttc](https://crates.io/crates/rumqttc), [tungstenite](https://crates.io/crates/tungstenite)
