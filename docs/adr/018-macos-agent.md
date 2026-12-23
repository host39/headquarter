# ADR-018: The macOS Agent

## Status

Accepted (recommended default from the #86 research; the owner may still change it)

## Context

Issue #86 asks how the agent runs on a Mac. The constraints are those of [ADR-017](./017-windows-agent.md): one Rust program with a blocking thread, a consent filter on the device, and updates checked against an offline release key. The owner approved macOS on 2026-12-23 **without a developer account**: nothing is signed with an Apple certificate or notarized.

## Decision

### Shape: A Package per Architecture

- **Targets** `aarch64-apple-darwin` and `x86_64-apple-darwin`, built on GitHub's Macs for **macOS 13 or later**. One package each instead of a universal one, so a Mac downloads and updates half as much. **Intel is switched off for now** (owner, 2026-12-23): its checks and release package run only while the GitHub repository variable `INTEL_MACS` is `true`, which the owner sets shortly before the first release. The same goes for every macOS and Windows job, with the variable `WINDOWS_AND_MACOS`.
- **An unsigned `.pkg` made with Apple's `pkgbuild`,** `headquarter-agent-<version>-arm64.pkg` and `-x86_64.pkg`, listed in `release.json` as kind `pkg`. A package can carry a daemon, create its user and be installed from the command line. A disk image or an app bundle can do none of that, and Homebrew would put the program where the Mac's user can change it.
- **The program is in `/opt/headquarter-agent/bin`,** owned by root. `/usr/local/bin` and `/opt/homebrew` belong to the person who installed Homebrew, and the updater runs this program as root.

| Place | Content |
| --- | --- |
| `/etc/headquarter-agent/config.json` | The config and device policy, root's, readable by the agent |
| `/var/db/headquarter-agent` | The device key, state and downloads, the agent's alone |
| `/var/db/headquarter-agent-update` | The updater's own copies |
| `/var/log/headquarter-agent` | The agent's log, for administrators to read |

### Two Daemons

- **`com.host39.headquarter.agent`** runs as `_headquarter-agent`, a hidden user with no password, shell or home folder, which the package creates. launchd starts it with the Mac and again after a failure. An agent that is not configured or not enrolled ends without a failure, so launchd leaves it down.
- **`com.host39.headquarter.agent.update`** runs as root when the agent leaves an update request, and at startup, so an update that a restart cut off is finished. It checks the signature, the version and the hashes again, installs with `installer`, and waits for the new agent to reach the hub. When it does not, the updater installs the release before it. Like for a `.deb`, that release must still be on the hub.
- **The agent writes its own log file** and starts a new one at 1 MiB. launchd keeps the log of a daemon open for as long as it runs, so the system's log rotation would leave it writing to a deleted file.

### Collectors

System calls and three kinds of files every user may read. No other process starts. Nothing here asks for a privacy permission (Full Disk Access and the like).

| Field | Source |
| --- | --- |
| `device.hostname`, `device.os`, `device.kernel`, `device.model` | `sysctl`: the name without `.local`, `macOS 26.2 (25C56)`, the Darwin release, and the model id such as `Mac16,1` |
| `device.uptime` | The monotonic clock, sleep included |
| `health.cpu`, `health.memory` | The kernel's host statistics. Memory is what Activity Monitor calls Memory Used |
| `health.load` | `getloadavg` |
| `health.disk` | Local volumes Finder shows. The system's own volumes share the space of `/`, and opened disk images are left out |
| `health.battery` | IOKit's power sources, the built-in battery only |
| `net.addresses` | `getifaddrs`. Every VPN is a `utun` interface: Tailscale is known by its address ranges, WireGuard by the socket `wg-quick` keeps, and any other is `vpn` |
| `net.dns` | `/etc/resolv.conf`, which macOS writes for the main network |
| `apps.host39` | The bundle id and version of the apps in `/Applications` |
| Log files | At paths both policies list, like on Linux |

**Not Supported on macOS:**

- `health.temperature`: only private interfaces give it, and they differ by chip.
- `device.lock`, `net.tailnet` and `containers.list`, for the reasons in ADR-017. The containers of Docker Desktop belong to the signed-in person.
- The system log. `log stream` runs as another process all the time and reads far more than a journal.
- The write capabilities for DNS, hosts and routes. Only `agent.update` applies.

### Unsigned Packages

- **Gatekeeper refuses the package on a double-click** when a browser downloaded it. `sudo installer -pkg <file> -target /` in Terminal does not ask Gatekeeper and is the documented way in.
- The program carries the linker's ad hoc signature, without which Apple silicon runs nothing. It names no one and proves nothing.
- What protects a download is the signed manifest, as on Windows.

## Measurements

From the release build on GitHub's Macs, against a stand-in hub, idle for a minute after a report:

| Measured on 2026-12-23 | Intel, macOS 15 | Apple silicon, macOS 15 |
| --- | --- | --- |
| Program | 1833 KiB (654 KiB with `xz -9e`) | 1439 KiB (612 KiB) |
| Memory, resident | 3.5 MiB | 5.2 MiB |
| Processor time in the minute | under 10 ms | 20 ms |
| Threads | 1 | 1 |

The agent is a single thread. macOS counts processor time in steps of 10 ms here.

Not measured: a real Mac, a MacBook's battery use, and sleep and wake.

## Consequences

### Positive

- The Linux design carries over: a user of its own, a root updater that trusts nothing, and the same config.
- The agent asks for no privacy permission, so macOS shows no prompt.

### Negative

- Installing needs Terminal for as long as nothing is signed.
- macOS tells the person that a background item was added, and lets them turn it off. The agent then stops until it is turned on again in System Settings.
- No temperatures and no system log.

### Neutral

- Removing the agent is a script, since macOS has no uninstaller for packages.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Tarball with an install script | Leaves no receipt, and is a second installer to test; a package runs the same scripts |
| Homebrew formula or cask | Files owned by the person's account, updates outside the hub |
| Universal binary | Twice the download for every update |
| Running as root | A flaw in the agent would own the Mac; no collector needs it |
| `SMAppService` or a login item | Needs an app bundle and a signature, and runs only for a signed-in person |
| `powermetrics` for temperatures | Runs as root, and is another process |

## References

- Issue #86; build issues #88 and #91
- `launchd.plist(5)`, `pkgbuild(1)`, `installer(8)`
- [Creating launch daemons](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html), [Gatekeeper](https://support.apple.com/guide/security/gatekeeper-and-runtime-protection-sec5599b66df/web)
