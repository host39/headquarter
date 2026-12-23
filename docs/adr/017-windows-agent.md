# ADR-017: The Windows Agent

## Status

Accepted (recommended default from the #87 research; the owner may still change it). The points marked **Awaiting the owner** are listed again in [Open Choices for the Owner](#open-choices-for-the-owner).

## Context

Issue #87 asks how the agent runs on Windows 10, Windows 11 and Windows Server. These constraints were set before:

- The agent is one Rust program with a blocking thread, no async runtime and no HTTP client crate ([ADR-007](./007-agent-language-and-footprint.md)). It reports only what the policy on the device and the policy on the hub both allow ([ADR-010](./010-consent-and-permission-model.md)).
- Updates are checked on the device against an offline release key, by an updater that trusts nothing the agent wrote ([ADR-012](./012-agent-packaging-signing-and-updates.md)).
- Nothing is code signed. The owner approved Windows on 2026-12-23 without a developer account, and app signing is out of scope for every project.

## Decision

### Shape: One Program That Installs Itself

- **Targets** `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`, built on GitHub's Windows runners with Microsoft's linker and the C runtime inside the program, so it needs no Visual C++ package. The other release settings are those of the Linux builds. 32-bit Windows is left out: Windows 11 has no 32-bit edition. The jobs on those runners are switched off for now (owner, 2026-12-23): they run only while the GitHub repository variable `WINDOWS_AND_MACOS` is `true`, which the owner sets shortly before the first release.
- **A release has one bare `.exe` per architecture,** `headquarter-agent-<version>-x64.exe` and `-arm64.exe`, listed in `release.json` as kind `exe`. The program has `install` and `uninstall` commands for an administrator's prompt. An MSI would add a second toolchain and a second place that knows the services, for a program that is a single file.
- **Program Files holds the program, ProgramData everything else.** `C:\Program Files\headquarter-agent\headquarter-agent.exe`, and `C:\ProgramData\headquarter-agent` with the config, the state, the logs and the update folders.

### Two Services

| | `headquarter-agent` | `headquarter-agent-update` |
| --- | --- | --- |
| Runs | From startup, delayed | Only while an update installs |
| Account | `NT SERVICE\headquarter-agent`, a virtual account | The system (`LocalSystem`) |
| May write | Its state, log and download folders | The program and the updater's folder |

- **A virtual account** has no password, belongs to this one service and owns nothing else on the computer. The service's token is write restricted (service SID type Restricted): it may write only where its own id is named, not wherever all users may. It keeps one privilege, `SeChangeNotifyPrivilege`, which every program needs to walk folders. `LocalService` would share its files with every other service of that account.
- **The data folder is closed to users.** Only the system, administrators and the agent's account may open it, set as protected rules that inherit nothing from ProgramData. The agent reads its config but cannot change it, so the device policy stays with the computer's administrators. A folder that existed before and belongs to someone else is refused, since any user may create folders in ProgramData.
- **The device key** is a file in the closed state folder, like on Linux. DPAPI would add no protection against an administrator, and nobody else can read the file.
- **The agent may start the updater and see its state, nothing more.** The updater checks the signature, the version and the hashes again, stops the agent, swaps the program and starts it. Windows does not overwrite the file of a running program but lets it be renamed, so the old one steps aside. When the new agent does not reach the hub within ten minutes, the updater puts the old one back.
- **Restarts.** Windows starts the agent again 5, 60 and 300 seconds after a failure. An agent that is not enrolled stops without a failure.

### Collectors

Win32 calls and the registry only: no WMI, no PowerShell, no other process. The calls live in `packages/os`, the one crate of the workspace that may use `unsafe`.

| Field | Source |
| --- | --- |
| `device.hostname` | The DNS host name of the computer |
| `device.os`, `device.kernel` | Registry: edition and release (`Windows 11 Pro 24H2`), and version, build and update (`10.0.26100.4652`) |
| `device.model` | Registry: the maker and product the firmware names |
| `device.uptime` | `GetTickCount64` |
| `health.cpu` | `GetSystemTimes`, the busy share since the last sample |
| `health.memory` | `GlobalMemoryStatusEx` |
| `health.disk` | Every fixed drive with a letter |
| `health.battery` | `GetSystemPowerStatus` |
| `net.addresses`, `net.dns` | `GetAdaptersAddresses` for adapters that are up |
| `apps.host39` | The machine's list of installed programs, by a homepage under `github.com/host39/` |

**Not Supported on Windows:**

- `health.load`: Windows has no load average, and it is never estimated.
- `health.temperature`: the only source without a driver is a WMI class that most computers leave empty.
- `device.lock`: whether an account has a password says little on a computer with several accounts, and the service cannot see it for all of them.
- `net.tailnet` and `containers.list`: the ZTNET component and the container engines' services run on Linux and OpenWrt. Docker Desktop belongs to one signed-in user.
- **Every log source.** The Windows Event Log needs its own source in the catalog, and the agent's account would need the Event Log Readers group. **Awaiting the owner:** add it later as `logs.eventlog`, Personal and off by default like the journal.
- The write capabilities for DNS, hosts and routes. Only `agent.update` applies.

### Unsigned Programs

- A browser download carries a mark that makes SmartScreen warn on a double-click. The documented way in is the elevated prompt, after `Unblock-File`.
- **Smart App Control blocks unsigned programs with no way to allow a single one.** It is on only in some new installations of Windows 11. The agent cannot run there until the owner turns it off.
- What protects a download is the signed manifest: its SHA-256 for the first install, checked by hand, and the agent's own check for every update.

## Measurements

From the release build on GitHub's Windows runners, against a stand-in hub, idle for a minute after a report:

| Measured on 2026-12-23 | x64, Windows Server 2025 | arm64, Windows 11 |
| --- | --- | --- |
| Program | 1803 KiB (739 KiB with `xz -9e`) | 1613 KiB (647 KiB) |
| Memory, private | 1.9 MiB | 2.4 MiB |
| Memory, working set | 10.9 MiB | 12.9 MiB |
| Processor time in the minute | 16 ms | 16 ms |
| Threads | 6 | 7 |

The working set counts the system's libraries, which other programs share. The threads are the agent's one, the service control's, and those Windows keeps in every program.

Not measured: a real computer, a laptop's battery use, and sleep and resume.

## Consequences

### Positive

- The same core, consent filter and update check as on Linux, with one more crate for the operating system's calls.
- Installing needs no installer, runtime or package manager.
- A flaw in the agent reaches its own three folders and the fields it reports, not the computer.

### Negative

- Unsigned programs warn, and computers with Smart App Control on are out of reach.
- No logs and no temperatures from Windows.
- Programs a person installed only for their own account do not show under `apps.host39`, since their list is in that person's registry.

### Neutral

- `uninstall` leaves the program and its data, because a running program cannot delete itself and the data holds the device's identity. The guide lists the folders to delete.

## Open Choices for the Owner

1. Logs from the Windows Event Log (default: not collected).
2. Code signing, if a certificate is ever bought. Nothing in this design changes with it.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| MSI (WiX) | A second toolchain for one file and two services; unsigned, it warns the same |
| `winget`, Chocolatey or Scoop package | A third party between the release and the device |
| Running as `LocalSystem` | A flaw in the agent would own the computer |
| Scheduled task instead of a service | No supervision, and a poll that waits needs a program that keeps running |
| Updating from inside the agent | The agent would need the right to replace programs |
| WMI for the collectors | Slow, needs COM, and starts a host process for values the Win32 calls give directly |
| `windows-gnu` target | Needs the MinGW toolchain, while Microsoft's is Rust's default on Windows and on the runners |

## References

- Issue #87; build issues #88 and #93
- [Service accounts](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts), [service SID types](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info), [Smart App Control](https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/overview)
