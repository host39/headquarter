# ADR-007: Agent Language and Router Footprint

## Status

Accepted (recommended default from the #18 research; the owner may still change it)

## Context

The Headquarter agent runs on Linux servers and on OpenWrt routers ([ADR-006](./006-shared-device-component-with-ztnet.md)). The smallest router class in the requirements has roughly 8 to 16 MB of flash and 128 MB of RAM and must keep routing with WireGuard running. OpenWrt support starts at 25.12, which packages with apk.

OpenWrt's own guidance says 8 MB flash and 64 MB RAM devices "will work but may be somewhat limited regarding installing additional packages", that usable flash on an 8 MB device is typically 7 MB or less before the overlay, and recommends 16/64 as the minimum with 128 MB RAM preferred. The 25.12 release keeps roughly the same hardware set as 24.10, while images keep growing (for example an ath79 device went from about 4 MB in 19.07 to about 6.9 MB in 25.12.0-rc1).

Issue #18 asks which language suits old and new routers, which TLS stack the agent uses, which targets ship first, and whether one build serves every device or routers need a separate implementation.

## Decision

- **Language: Rust, one codebase.** The agent is one Rust crate family: a small core (identity, transport, scheduling, consent filter) plus capability modules behind Cargo features. Servers and routers build the same code with different feature sets. Routers do not get a separate implementation.
- **One binary per target, not per device class.** Each release builds one static musl binary for each target below. Feature sets differ by platform (OpenWrt builds leave out systemd, Docker and journal modules), not by router size.
- **No async runtime in the agent.** The agent is a single-threaded blocking loop that sleeps until the next report or command. No Tokio. Transport details stay with #19; whatever it picks must run without an async runtime or justify the size it adds.
- **TLS: rustls with the aws-lc-rs provider and hybrid post-quantum key exchange** (`prefer-post-quantum`, `X25519MLKEM768` first), the same choice RSAuth makes for its outbound fetches. The hub's CA or pinned key comes from enrollment (#20); the agent does not ship a public root store. The ring provider is the fallback only if aws-lc-rs breaks on a MIPS target, because rustls 0.23.49 marks `rustls::crypto::ring::default_provider` deprecated for lacking post-quantum key exchange.
- **Release profile.** `opt-level = "z"`, LTO, one codegen unit, `panic = "abort"`, stripped, built against a size-optimized standard library (`-Z build-std` with `optimize_for_size` and immediate abort). That needs a pinned nightly for every target, so all agent release builds use one pinned nightly; the hub stays on stable.
- **MIPS links as static non-PIE** (`-C relocation-model=static`). Static PIE MIPS builds crashed at TLS setup in the spike (see Risks).
- **Targets in the first release:**

| Target | Rust tier | Devices | First release |
| --- | --- | --- | --- |
| `x86_64-unknown-linux-musl` | 2 (host tools) | Servers, x86 routers | Yes |
| `aarch64-unknown-linux-musl` | 2 (host tools) | Raspberry Pi, MediaTek Filogic and other arm64 routers | Yes |
| `armv7-unknown-linux-musleabihf` | 2 | IPQ40xx and other Cortex-A7/A9 routers, older Pis | Yes |
| `mipsel-unknown-linux-musl` | 3 | MT7621, MT76x8 (OpenWrt `mipsel_24kc`) | Yes, best effort |
| `mips-unknown-linux-musl` | 3 | ath79 (OpenWrt `mips_24kc`) | Yes, best effort |

- **Router size classes.** Routers with 16 MB flash or more and 128 MB RAM are supported. 8 MB flash routers are not a supported class in the first release: the agent fits in bytes (about 0.3 to 0.5 MB compressed), but OpenWrt itself leaves little or no overlay on them and the bundled ZTNET build cannot fit. An 8 MB device that has the space may still install the package.
- **No shell script agent.** A ucode or shell script with `uclient-fetch` would be the lightest OpenWrt option, but it would be a second implementation of identity, consent and the protocol that only covers OpenWrt. One Rust agent is cheaper to keep correct.

## Measurements

Measured on 2026-12-19 in a Linux container with a throwaway spike agent: it reads a JSON config file, reads the CA from a file, collects hostname, uptime, load, memory and per-interface counters from `/proc`, posts one JSON report over HTTPS with a bearer token, and sleeps on a timer. Every binary below delivered a report to a local TLS 1.3 server (OpenSSL 3.5); non-x86 targets ran under `qemu-user` 8.2.

Toolchains: Rust stable 1.97.0 and nightly 1.103.0 (2026-12-18), rustls 0.23.49, ring 0.17.14, ureq 3.6.0, serde_json 1.0.157, linking through `cargo-zigbuild` with Zig 0.17.1 (musl 1.2.5). Go 1.24.7 with `CGO_ENABLED=0 -trimpath -ldflags="-s -w"` (`GOMIPS=softfloat`, `GOARM=7`).

### Binary Size

Stripped size / `xz -9e` size, in KiB. "Stock std" uses the prebuilt standard library (stable) for tier 2 targets and `-Z build-std` without size options for MIPS. "Small std" adds `optimize_for_size` and immediate abort. "Minimal HTTP" is rustls plus a hand-written HTTP/1.1 request; "ureq" uses the ureq client.

| Target | ring, minimal HTTP, stock std | ring, minimal HTTP, small std | ring, ureq, small std | aws-lc-rs PQ, minimal HTTP, small std |
| --- | --- | --- | --- | --- |
| `x86_64-unknown-linux-musl` | 1304 / 625 | 953 / 482 | 1179 / 574 | 1658 / 552 |
| `aarch64-unknown-linux-musl` | 1088 / 561 | 768 / 434 | 977 / 524 | 1285 / 503 |
| `armv7-unknown-linux-musleabihf` | 910 / 385 | 598 / 262 | 783 / 336 | 975 / 404 |
| `mips-unknown-linux-musl` | 1230 / 383 | 847 / 277 | 1137 / 362 | 1504 / 460 |
| `mipsel-unknown-linux-musl` | 1230 / 389 | 846 / 281 | 1137 / 367 | 1506 / 468 |

With `gzip -9` instead of xz, the MIPS little-endian agent is 372 KiB (ring) and 628 KiB (aws-lc-rs); armv7 is 334 KiB and 522 KiB. A Rust hello world with the small std is 25 KiB on x86_64 and 92 KiB on mipsel, so nearly all of the agent's size is TLS, HTTP and JSON.

The same agent in Go:

| Target | Stripped | gzip -9 | xz -9e |
| --- | --- | --- | --- |
| `linux/amd64` | 5716 | 2389 | 1898 |
| `linux/arm64` | 5376 | 2181 | 1624 |
| `linux/arm` (v7) | 5568 | 2294 | 1674 |
| `linux/mips` (softfloat) | 6336 | 2217 | 1543 |
| `linux/mipsle` (softfloat) | 6336 | 2201 | 1570 |

### Memory and Idle Cost

Measured natively on x86_64 only (`VmHWM` after one report, then idle with a one hour interval). 32-bit router targets should use less; that was not measured.

| Build | Peak RSS | Threads | Context switches in 60 s idle |
| --- | --- | --- | --- |
| Rust, ring, minimal HTTP, stock std | 1280 KiB | 1 | 0 |
| Rust, ring, minimal HTTP, small std | 1020 KiB | 1 | 0 |
| Rust, ring, ureq, small std | 1660 KiB | 1 | 0 |
| Rust, aws-lc-rs PQ, minimal HTTP, small std | 1776 KiB | 1 | 0 |
| Go | 6376 KiB | 5 | 0 |

The container runs under gVisor, so context switch counts are a weak signal; a sleeping single-threaded Rust process has no timers of its own, while the Go runtime keeps background threads.

### What the Numbers Mean

- On a 16 MB router the Rust agent with post-quantum TLS costs about 0.5 MB of flash and under 2 MB of RAM. The Go agent costs about 1.6 to 2.4 MB of flash and over 6 MB of RAM before any real feature.
- Post-quantum TLS through aws-lc-rs adds about 180 to 190 KiB compressed over ring on MIPS. That is the price of one crypto stack with RSAuth and of not building on a deprecated provider.
- ureq adds about 85 to 90 KiB compressed over a hand-written request. #19 decides the transport; the agent should use the smallest client that does it.

## Consequences

### Positive

- One implementation of identity, consent and the protocol for every device, and Rust shared with the hub (#25 can be a plain crate used by both).
- Fits the 16 MB / 128 MB class with room for WireGuard and log buffers.
- No runtime dependency on OpenWrt libraries, so one package works across OpenWrt releases from 25.12 on and on plain Linux.

### Negative

- Agent release builds depend on a pinned nightly, and MIPS is tier 3: no prebuilt std, no upstream CI, and codegen bugs were the reason for the 2023 demotion. #29 must pin the nightly, build and run every target under QEMU, and size-check each binary.
- A static binary carries its own TLS instead of sharing OpenWrt's mbedTLS.
- 8 MB flash routers are not a supported class in the first release.

### Neutral

- ZTNET's network component is Go (upstream Tailscale) and much larger; whether the bundle fits a router is decided in host39/ztnet#15, not here.
- Feature sets per platform are a packaging concern for #13, #14 and #23.

## Risks

- **MIPS static PIE crash.** MIPS binaries linked as static PIE by Zig crashed with SIGSEGV right after reading the CA file, under QEMU; static non-PIE builds of the same code ran. It may be a QEMU, Zig or LLVM issue; it was not tested on real hardware. Keep non-PIE for MIPS until it is understood.
- **aws-lc-rs on MIPS is untested upstream.** It built and delivered reports on both MIPS targets in the spike, but aws-lc-rs does not list MIPS among its tested platforms. If it breaks, use ring on MIPS until it is fixed, and say so in the release notes.
- **Post-quantum negotiation not confirmed.** The test server (OpenSSL 3.5) offers `X25519MLKEM768` by default, but the spike did not record which group was negotiated.
- **Not measured on hardware.** Memory, CPU and idle wakeups on real routers, and flash use on JFFS2 or UBIFS overlays (which compress with their own algorithms) are unmeasured. #14 should measure them on one ath79 or MT7621 router and one arm router before the first release.
- **Not measured: linking OpenWrt's mbedTLS or wolfSSL, and the ucode plus `uclient-fetch` baseline.** Both need the OpenWrt SDK or package feed, which this research could not reach. They are expected to be smaller on flash (mbedTLS is already in 25.12 images) but would tie the agent to OpenWrt's library versions, and the script baseline is rejected above for other reasons.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Go | Three to six times larger on flash and about four times the RAM in the spike; a second language beside the Rust hub |
| ucode or shell with `uclient-fetch` | Smallest on OpenWrt, but a second implementation that covers only OpenWrt and is harder to test |
| Rust linking OpenWrt's mbedTLS | Smaller, but ties each package to OpenWrt library versions, needs the OpenWrt SDK in CI, and gives no post-quantum key exchange |
| Rust with ring | Smaller on MIPS by about 180 KiB, but ring has no post-quantum key exchange and its rustls provider is deprecated; kept as the MIPS fallback |
| Separate router build of the agent | Two codebases for one protocol; Cargo features already remove what routers do not need |
| Tokio-based agent | Adds threads and size for no gain in a process that sleeps between reports |

## References

- Issue #18 and the issues that build on it: #14, #19, #27, #29
- [ADR-006](./006-shared-device-component-with-ztnet.md), shared device component with ZTNET
- [Multi-node architecture](../multi-node-architecture.md), core agent plus capability modules
- [OpenWrt 8/64 warning](https://openwrt.org/supported_devices/864_warning)
- [OpenWrt 25.12.0 release announcement](https://forum.openwrt.org/t/openwrt-25-12-0-stable-release/247228/1)
- [Rust platform support](https://github.com/rust-lang/rust/blob/main/src/doc/rustc/src/platform-support.md), MIPS musl targets in tier 3
- [Go on MIPS](https://go.dev/wiki/GoMips)
- [aws-lc-rs platform support](https://aws.github.io/aws-lc-rs/platform_support.html)
- [rustls post-quantum key exchange](https://docs.rs/rustls-post-quantum)
- RSAuth ADR-010, hybrid post-quantum TLS on aws-lc-rs
