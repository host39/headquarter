# Headquarter Agent

`headquarter-agent` is the device agent's core, shared by every platform: config, enrollment, identity, the hub connection, scheduling and the consent filter. Capability modules plug into it behind Cargo features. It follows [ADR-007](../../docs/adr/007-agent-language-and-footprint.md) (one blocking thread, no async runtime, rustls on aws-lc-rs), [ADR-008](../../docs/adr/008-agent-transport-and-wire-protocol.md) (long poll over one kept-alive HTTPS connection), [ADR-009](../../docs/adr/009-device-enrollment-identity-and-trust.md) (Ed25519 identity, pinned hub key) and [ADR-010](../../docs/adr/010-consent-and-permission-model.md) (the config is the ceiling). Messages come from [`headquarter-protocol`](../../packages/protocol/README.md).

## Commands

```text
headquarter-agent [--config <path>] [run]
headquarter-agent [--config <path>] enroll [--token-file <path>]
headquarter-agent [--config <path>] status
headquarter-agent [--config <path>] sample
headquarter-agent [--config <path>] apply <capability> <arguments>
headquarter-agent [--config <path>] update-apply
headquarter-agent smart                          # Linux
headquarter-agent user-services                  # Linux with the user-services feature
headquarter-agent --version
headquarter-agent install [--hub <host:port>]    # Windows
headquarter-agent uninstall                      # Windows
```

- `enroll` reads the token from `--token-file` or from standard input, so it stays out of shell history and process lists. It generates a new key, connects to the hub only if the hub's key matches the pin inside the token, and prints the device id, the key fingerprint to compare in the portal, and the state. The token file is deleted once the hub accepted it.
- `run` (the default) is the service: it polls, reports and runs commands until it is stopped.
- `status` prints the device id, key fingerprint, hub, settings version and report interval.
- `sample` prints, as JSON, what the collectors read on this machine within the device policy, and the allowed fields it has no source for. It does not contact the hub and needs no enrollment, so a device owner can see what the agent would share before enrolling. The owner policy on the hub can narrow it further.
- `apply` runs one change on this machine the way a command from the hub runs, within the device policy (the owner policy lives on the hub), and prints the outcome as JSON: `{"outcome":"applied"}`, `{"outcome":"failed","reason":"..."}` or `{"outcome":"refused","reason":"policy.device_off"}`. It exits with 1 unless the change was applied. The arguments are the command's JSON, for example `headquarter-agent apply hosts.entries '{"op": "put", "name": "tv.lan", "address": "192.168.1.40"}'`. It is for trying a capability on a device by hand and for the OpenWrt package check.
- `update-apply` is the updater (see Updates). The update unit runs it as root; it prints the outcome as JSON, or that no update was requested.
- `smart` asks the disks for their health (see Disk Health). Its timer runs it as root.
- `user-services` exports problem services from the current user's systemd manager (see [Rootless Service Status](#rootless-service-status)).
- `install` and `uninstall` put the program and its services in place on Windows and take the services away (see Windows). The service manager starts `service` and `update-service`.

The config path defaults to `/etc/headquarter-agent/config.json`, to `/etc/config/headquarter-agent` on OpenWrt (see OpenWrt Package) and to `C:\ProgramData\headquarter-agent\config.json` on Windows. Logs go to standard error as `LEVEL key field=value` lines; systemd and procd add the time. The Windows services write to a file, and so does the agent on macOS with `--log-file <path>` before the command. Secrets (the token secret, private keys) are never logged.

## Config File

JSON on Linux, Windows and macOS, UCI on OpenWrt (below). On Linux and macOS the file is owned by root and readable by the agent's group (`root:headquarter-agent`, mode `0640`, see Linux Packages). Only `hub` is required. Unknown keys and unknown field or capability ids are refused, so a typo cannot widen or silently narrow the policy.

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
| `interface` | none | Interface the connection leaves through (`SO_BINDTODEVICE`, needs `CAP_NET_RAW` only before Linux 5.7). Linux and OpenWrt only: `source` picks the way out on Windows and macOS |
| `state` | `/var/lib/headquarter-agent`; `/etc/headquarter-agent` on OpenWrt, where `/var` is in RAM; `C:\ProgramData\headquarter-agent\state` on Windows; `/var/db/headquarter-agent` on macOS | State directory, created with mode `0700` |
| `interval` | none | Shortest report interval in seconds this device accepts (60 to 86400); a longer interval set by the owner applies as set |
| `fields` | every field of the platform | Fields this device allows (the device policy) |
| `capabilities` | none | Write capabilities this device allows |
| `read_only` | `false` | The agent keeps reporting but loads no write actuators and advertises no changes or updates. A Read Only enrollment applies the same restriction until the agent's account runs `headquarter-agent allow-changes` and restarts the agent. The local configuration still applies |
| `buffer` | 64 KiB on OpenWrt, 1 MiB elsewhere | Offline buffer cap in bytes (at least 4096) |
| `log` | `info` | `error`, `warn`, `info` or `debug` |
| `containers` | Docker's and rootful Podman's sockets, where they exist | Container engines for `containers.list` and container logs: absolute Unix socket paths or loopback `address:port` (see Containers); `[]` reads none |
| `palladium_socket` | none | Linux builds with the `palladium` feature only. The absolute path of the local Palladium socket, normally `/run/palladium/firewall.sock`, for a live status read. Grant the agent's operating-system user `status.read` in Palladium. The hub needs a held long poll to request the read |
| `palladium_policy_socket` | none | Linux builds with the `palladium` feature only. The absolute path of the local Palladium socket for live rules and workloads. Grant the agent's operating-system user `policy.read` in Palladium. The hub requires an administrator who owns the device or has a current policy grant from the device owner. Configure this path independently of the status socket. When Palladium enables rules caching, the agent can confirm an unchanged policy stamp through a fresh scoped read |
| `palladium_policy_preview_socket` | none | Linux builds with the `palladium` feature only. Opts in to live validation of proposed rules through an absolute local Unix socket path. Grant the agent's operating-system user `policy.manage` in Palladium. The agent opens a scoped session, validates the requested rule revision and workload incarnation, and closes the session without applying a change |
| `palladium_activity_socket` | none | Linux builds with the `palladium` feature only. The absolute path of the local Palladium socket for live retained Activity. Grant the agent's operating-system user `activity.read` and grant `destinations.read` only if authorized views need destinations. Activity views use a held poll and expire within one minute |
| `paths` | none | Log file patterns this device allows, such as `/var/log/nginx/*.log` (at most 32; absolute, `*` and `?` within one component, no `.` or `..`). The agent reads a file only when an administrator added a matching pattern on the hub and the owner shares it (see Logs) |
| `log_buffer` | 64 KiB on OpenWrt, 1 MiB elsewhere | Log line buffer cap in bytes (at least 4096); when full, the oldest lines go and the next batch tells the hub how many |

On OpenWrt the same keys live in one `config agent` section of `/etc/config/headquarter-agent`, so `uci set` and LuCI can edit it: `option` for each single value (`read_only` takes `0` or `1`), `list field` for each entry of `fields`, `list capability` for each entry of `capabilities` and `list path` for each entry of `paths`. Unknown options are refused there too.

```text
config agent 'agent'
 option hub '192.168.1.10:3443'
 option interface 'wg0'
 list field 'device.hostname'
 list field 'router.leases'
```

The device policy sent to the hub is what the config allows and the build can serve: a field no compiled module collects, or a capability no compiled module carries out, is left out, so the portal never offers a switch the device cannot honour. Allowed fields this machine has no source for are sent as `unavailable` (see Capability Modules).

## State Directory

| File | Content |
| --- | --- |
| `key.der` | The device's Ed25519 private key (PKCS#8), mode `0600` |
| `key.next.der` | The next key during a rotation, until the hub accepts it |
| `state.json` | Device id, accepted hub key pins, and the last settings with the owner policy |

Files are replaced by writing a temporary file and renaming it, so a crash leaves the old or the new content. On OpenWrt the package keeps this directory across `sysupgrade` (`keep.d`).

## How It Works

- **Enrollment.** The key comes from the OS random generator (blocking `getrandom`; a wait over 5 seconds is logged as `agent.key.entropy-slow`). The certificate is self-signed with fixed dates, built from the shared DER layout in `headquarter_protocol::certificate`. The new key replaces the old one only after the hub answered.
- **Connection.** TLS 1.3 only, `X25519MLKEM768` offered first, no session resumption, no SNI. The hub is accepted only when the SHA-256 of its key is in the pin list; names and dates are ignored. One connection is kept open and reused.
- **Loop.** Each turn fetches settings when the poll answer says they changed, sends Capabilities once per run after the device is Active, collects a sample when one is due, sends results and buffered samples, then long polls. The poll asks the hub to wait no longer than the time to the next report (the optional `wait` in `Poll`), so the single thread sleeps in a socket read between reports and commands and keeps no timer of its own. A hub wait of 0 turns this into plain periodic polling.
- **Consent filter.** Collectors are asked only for fields in the intersection of the device policy and the owner policy the agent last received; nothing is collected before it has one, and values outside the intersection are dropped again before buffering. Commands are refused with `read_only`, `policy.device_off`, `policy.owner_off`, `unsupported` or `invalid`, checked when each command runs. A repeated command id is ignored.
- **Offline buffer.** Samples wait in memory up to the cap, oldest dropped first, and go out oldest first in batches gzipped above 1 KiB. A sample batch the hub rejects with 400 or 413 is dropped.
- **Failures.** Network and server failures back off exponentially with full jitter from 5 seconds to 5 minutes. A closed kept-alive connection is retried at once on a new one. 401, 403 and 426 back off up to 1 hour and are logged once an hour. 429 and 503 honour `Retry-After`.
- **Rotation.** When the poll answer asks for it, the agent generates the next key, sends Rotate on the current connection, and reconnects with the next key. The first answer to the next key makes it the device key; a 401 to it means the hub never recorded it, and the agent goes back to the current key. Hub key rotation arrives as new pins in Settings.

## Capability Modules

A module implements `Collector` (reads catalog fields), `Tail` (reads new log lines) or `Actuator` (carries out one write capability) and is registered in `Modules::builtin` behind its Cargo feature. The core calls a collector only with fields the effective policy allows, a tail only with the effective policy (and drops any line outside it), and an actuator only with a validated action both policies permit.

| Feature | Module | Fields or capabilities |
| --- | --- | --- |
| `device` (default) | `modules::device` | `device.hostname`, `device.kernel`, `device.uptime` from `/proc`; `device.os` from `/etc/os-release`; `device.model` from the device tree, else DMI (placeholder strings such as "To Be Filled By O.E.M." are ignored) |
| `health` (default) | `modules::health` | `health.cpu` (busy share of `/proc/stat` since the last sample), `health.memory` (`MemTotal` less `MemAvailable`), `health.swap`, `health.load`, `health.load5`, `health.disk` and `health.inodes` (per mount point of local filesystems, first mount of each source, `statvfs` through rustix), `health.temperature` (hwmon inputs keyed by sensor and label, else thermal zones), `health.battery` (system batteries only, averaged) |
| `network` (default) | `modules::network`, `netlink` | `net.addresses` (one rtnetlink address dump; kind `wireguard`, `tailscale` or `local`; loopback and IPv6 link-local left out), `net.dns` (`/etc/resolv.conf`, or the upstream servers of systemd-resolved or OpenWrt's dnsmasq when it lists only local resolvers); `modules::tailnet`: `net.tailnet` (see ZTNET Network Status) |
| `apps` (default) | `modules::apps` | `apps.host39`: installed packages in the dpkg or apk database whose homepage is under `github.com/host39/` |
| `containers` (default) | `modules::containers` | Linux only: `containers.list`, one row per container of every engine: `engine` (`docker` or `podman`), `name`, `image`, `state` (`running`, `exited`, `restarting` and so on), `health` (`healthy`, `unhealthy` or `starting`, for one with a health check), `restarts` and `app` (see Containers) |
| `services` (default) | `modules::services` | Linux with systemd only: `services.list`, one row per service that failed or that systemd restarted: `name`, `state`, `restarts`. A job run by a timer is a service too, and is listed as failed until it runs well. A plain cron job is not seen. The units Podman makes for health checks are left out: `containers.list` has the health |
| `health` (default) | `modules::smart` | Linux only: `health.smart`, one row per disk (see Disk Health) |
| `logs` (default) | `modules::journal`, `modules::logread`, `modules::files`, `modules::containers` | Log sources (see Logs): `logs.journal` (Linux), `logs.logread` (OpenWrt), `logs.docker` and `logs.podman` (Linux, with `containers`), and files at the paths of the policy |
| `router` (default) | `modules::router`, `uci`, `wireguard` | OpenWrt only: `router.leases` (dnsmasq's lease file and odhcpd's, at the `leasefile` their UCI sections name; one row per address with MAC and hostname), `router.hosts` (`host` and `domain` sections of `/etc/config/dhcp` with a name and an address), `router.routes` (the main table from `/proc/net/route` and `/proc/net/ipv6_route`; rejected, local, loopback, link-local and multicast routes left out), `router.peers` (each WireGuard interface's peers over generic netlink: public key, endpoint, last handshake in Unix seconds; private and preshared keys are never parsed, and the buffer is zeroed), `router.firewall` (each zone's input, output and forward policy from `/etc/config/firewall`); the capabilities `dns.servers`, `hosts.entries` and `routes.static` (`modules::changes`, see OpenWrt Changes), and `tailnet.refresh` where ZTNET is installed (`modules::names`) |

On Windows `modules::windows` and on macOS `modules::macos` read the fields of `device`, `health`, `network` and `apps` through [`headquarter-os`](../../packages/os) (see Windows and macOS Package). Log files work on macOS as on Linux; the other log sources do not exist there.

The Linux and OpenWrt collectors start no process, except `systemctl show` for `services.list`, and read under a root directory (`/` in the binary, a fixture tree under `fixtures/` in tests). Disk use covers ext2/3/4, xfs, btrfs, zfs, f2fs, vfat, exFAT, NTFS, jffs2 and ubifs; tmpfs, squashfs, overlays and network filesystems are left out, so a hung NFS mount cannot block the agent's thread. Temperatures outside -60 to 200 °C come from absent sensors and are dropped.

**Unavailable, not guessed.** At start each collector reports the fields this machine has no source for: no system battery (peripheral batteries with scope `Device` do not count), no sensors, no `MemAvailable` (kernels before 3.14), no os-release, no model, no resolv.conf, no package database. They go to the hub in the device policy's `unavailable` list and show as Unavailable there; the owner cannot switch them on. A value that cannot be read at one moment (no CPU time passed, a file briefly missing) is left out of that sample, and the hub marks the old value stale. Packages for #13 and #14 must set their homepage to `https://github.com/host39/<repository>` to be listed under `apps.host39`.

UCI files are read as committed under `/etc/config`, never through a `uci` or `ubus` process; uncommitted changes in `/tmp/.uci` are not seen. The issue's planning note said WireGuard through ubus; the kernel's generic netlink family is what `wg show` itself asks, needs no rpcd plugin, and starts no process. `agent.update` (#31) has its own module; containers are read over the engine's API (below).

### ZTNET Network Status

When ZTNET installs the agent beside the official Tailscale daemon ([ADR-006](../../docs/adr/006-shared-device-component-with-ztnet.md)), `modules::tailnet` reports `net.tailnet`: one row with the daemon's `state` (`Running`, `Stopped`, `NeedsLogin`, `NeedsMachineAuth`, `Starting`), the node's DNS `name`, the client `version`, the `exit` node's address with its `exit_state` (`Online` or `Offline`) while one is in use, and up to four `health` warnings separated by semicolons. The tailnet addresses stay in `net.addresses` (kind `tailscale`).

- **Source.** One `GET /localapi/v0/status?peers=false` on the daemon's socket, `/var/run/tailscale/tailscaled.sock` (else `/run/tailscale/tailscaled.sock`), which the daemon lets any local user read. `peers=false` keeps every other device out of the answer; the tailnet's name (an account email on personal tailnets) is read past and not kept. No process starts, nothing is written, and the node key never leaves the daemon, so the two identities of ADR-006 stay apart.
- **Unavailable** when neither the socket nor `tailscaled` (`/usr/sbin`, `/usr/bin`) exists. An installed daemon that does not answer leaves the value out of that sample, logged once as `agent.tailnet.unreadable` until it answers again.
- The daemon logs to the journal (unit `tailscaled`) or to `logread`, so its own lines reach the hub through `logs.journal` or `logs.logread` when the owner shares them.

### Containers

`modules::containers` reads Docker and Podman with plain HTTP/1.1 on a Unix socket or a loopback TCP port. The agent sends only `GET` requests, first `/version` once per endpoint (an engine component named Podman makes it `podman`). Each request times out after 5 seconds.

- **Docker** answers `/containers/json?all=1`. A container's `health` comes from the list's status text, so it works through the proxy; its restart count comes from `/containers/{id}/json`. That answer also holds the container's environment; the agent parses past it and keeps only `RestartCount`.
- **Podman** (tested with 4.9 and 5.4) answers its own list, `/v5.0.0/libpod/containers/json?all=1`, which holds health and restart counts, so nothing is inspected. Its Docker-compatible list has no health.

- **Which engines.** The `containers` config key lists the endpoints. Left out, the agent uses `/run/docker.sock` and `/run/podman/podman.sock` where they exist. A machine with neither, or with `"containers": []`, reports `containers.list` as unavailable, never as an empty list. An endpoint that does not answer leaves the whole value out of that sample (logged once as `agent.containers.unreadable` until it answers again), so a partial list never stands in for the whole one. The agent's user can open neither Podman's rootful socket nor the socket of a rootless user (`/run/user/<uid>/podman/podman.sock`), whose folders are closed to it, so Podman always needs the [proxy](#container-proxy) and its sockets in this key: one for the rootful engine and one for each rootless user.
- **Quadlet containers** are services too. systemd removes the container when its service stops and makes a new one, so a stopped one disappears from the list and its `restarts` starts at 0 again. `services.list` includes rootful failures and restarts and those of users who enable [Rootless Service Status](#rootless-service-status).
- **One name twice.** Give containers names that differ between the engines of a machine. Alerts, app links and logs go by engine and name, and rootful and rootless Podman are both `podman`.
- **`app`.** The value of the container's `headquarter.app` label, which an owner sets to name the app the container serves (`labels: { headquarter.app: Wiki }` in a compose file), else the host39 repository of an image whose `org.opencontainers.image.source` label is under `github.com/host39/`. Hub app records (#35) match on it. No other label is read.
- **Access.** The engine sockets belong to `root` and the `docker` group. Whoever can use them can start a privileged container, which is root on the machine, so the package never adds the agent's user to that group and the agent works without it. A proxy that passes every `GET` for containers is not enough either: `/containers/{id}/archive` hands out any file of a container and the inspect answer its environment, secrets included. Run the [proxy that ships here](#container-proxy) instead. Until the agent can reach an engine, `containers.list` stays without a value and the warning above names the endpoint and the error (`Permission denied` on the raw socket).
- **Measured** on 2026-12-19 against Docker 29.9.3 on x86_64: `headquarter-agent sample` listed a running container with its `headquarter.app` label, one exited after three restarts (`restarts` 3) and one only created; with the socket moved away it reported `containers.list` as unavailable.
- Container actions (start, stop, restart, pull, remove) are a later step, each a write capability that is off by default.

### Rootless Service Status

The Linux agent already reads the system manager. For a rootless Podman account, a user timer can read that account's manager once a minute and leave a snapshot of failed and restarted services. The agent can read the snapshot through its existing `headquarter-agent` group. The account keeps control of its own manager and socket. It also controls what appears in its snapshot, so opt in only accounts you trust to report their own service status. The `user-services` Cargo feature is on in the default build. The MIPS router releases use the `standard` feature set and ship without the exporter or its user units.

Upgrade the hub before upgrading reporting agents and enabling the exporter. Older hubs reject reports with the new service manager records. On an existing tarball installation, verify the release tarball as described under [Release Builds](#release-builds), then rerun its `sudo ./install.sh` once to install the new user units. The tarball auto-updater replaces the agent binary only.

On the agent host, have the administrator create the shared directory and one export directory for each opted-in user. Replace `containers` with that account. The setgid bit gives new snapshots the agent's group, while the numeric directory name identifies their source.

```bash
user=containers
uid=$(id -u "$user")
sudo install -d -o root -g headquarter-agent -m 0751 /var/lib/headquarter-agent-user-services
sudo install -d -o "$user" -g headquarter-agent -m 2710 "/var/lib/headquarter-agent-user-services/$uid"
```

In that user's login session, start the exporter and enable its timer. If the rootless services should keep running after logout, also keep the user's systemd manager running with `loginctl enable-linger` as part of the host's rootless service setup.

```bash
systemctl --user daemon-reload
systemctl --user start headquarter-agent-user-services.service
systemctl --user enable --now headquarter-agent-user-services.timer
```

Share `services.list` in the device policy to see the user UID next to affected services and to enable the [service alerts](../../docs/alerts.md). The same unit name in two managers has a separate alert instance for each. A missing or invalid export, or one older than five minutes, shows the account's status as unavailable. An alert stays open while its status is unavailable and can recover after a fresh snapshot and the normal calm period. The export accepts up to 32 users and reports up to 64 problems per user, with failed units first. If a snapshot or a report with user managers exceeds its row limit, listed problems still count and omitted services for that manager are treated as unknown. If a system-only report exceeds the limit, the agent leaves out the field and the last complete report goes stale.

To turn reporting off, run `systemctl --user disable --now headquarter-agent-user-services.timer` in the user's session and remove the UID's export directory. Remove that registration before deleting the account so a future account with the same UID does not inherit it. Disable the timer before removing the agent package. An open alert for that manager needs a fresh recovery reading or an alert rule that excludes the instance.

### Disk Health

`health.smart` says what each disk reports about itself through SMART: `disk` (`/dev/sda`), `model`, `health` and, when something is wrong, `problem`. Asking a disk needs root, which the agent does not have. A root unit of its own asks through `smartctl` every 10 minutes and leaves the answer in `/var/lib/headquarter-agent-smart/smart.json`, without serial numbers. It has no network and starts off:

```bash
sudo apt install smartmontools
sudo systemctl start headquarter-agent-smart.service    # the first answer
sudo systemctl enable --now headquarter-agent-smart.timer
sudo systemctl restart headquarter-agent
```

- **Restart the agent once** after the first answer is there, as above. The agent decides at its start which fields the machine has.
- **A problem** is a disk that fails its own check, has pending or unreadable sectors, or stopped answering.
- **Sleeping disks** are not woken up. They keep their last answer.
- **Old answers are not reported.** When the timer stops, the field goes stale after an hour instead of repeating an old `Passed`.
- Disks behind some USB adapters and RAID controllers do not answer `smartctl`.

### Container Proxy

[containers-proxy](./containers-proxy/) is HAProxy with a configuration that passes `GET /version`, `GET /containers/json`, Podman's own list and `GET /containers/{id}/logs`, and answers `403` to everything else. It listens on a Unix socket for the agent's group, not on a port, which every account on the machine could reach. Copy the folder to the device, then follow the steps of each engine from it, as root.

#### Docker

```bash
export AGENT_GID=$(getent group headquarter-agent | cut -d: -f3)
export ENGINE_GID=$(stat -c %g /var/run/docker.sock)
install -d -o 99 -g headquarter-agent -m 750 /var/lib/headquarter-containers/docker
printf 'AGENT_GID=%s\nENGINE_GID=%s\n' "$AGENT_GID" "$ENGINE_GID" > .env
docker compose up -d
```

Set `"containers": ["/var/lib/headquarter-containers/docker/engine.sock"]` in the agent's config and restart it. Docker's restart counts are lost: they come from the inspect request, which the proxy refuses, so `restarts` stays empty.

#### Podman

The proxy is a [Quadlet unit](./containers-proxy/headquarter-containers.container), the same file for rootful Podman and for a rootless user. For rootful Podman:

```bash
install -D -m 644 -t /etc/containers/systemd/headquarter-containers haproxy.cfg headquarter-containers.container
install -d -g headquarter-agent -m 2750 /var/lib/headquarter-containers/0
systemctl daemon-reload
systemctl enable --now podman.socket
systemctl start headquarter-containers
```

For the containers of a rootless user, here `apps`, who needs lingering on (`loginctl enable-linger apps`) to have them run without a login:

```bash
uid=$(id -u apps)
install -D -m 644 -t "/etc/containers/systemd/users/$uid/headquarter-containers" haproxy.cfg headquarter-containers.container
install -d -o apps -g headquarter-agent -m 2750 "/var/lib/headquarter-containers/$uid"
systemctl --user -M apps@ daemon-reload
systemctl --user -M apps@ enable --now podman.socket
systemctl --user -M apps@ start headquarter-containers
```

List every engine in the agent's config, with the user's id in place of 1500, and restart the agent:

```json
"containers": ["/var/lib/headquarter-containers/0/engine.sock", "/var/lib/headquarter-containers/1500/engine.sock"]
```

- **Quieter journal.** Podman's service writes several lines to the journal for each time it is asked. `Environment=LOGGING=--log-level=warn` under `[Service]` in a drop-in of `podman.service` (`systemctl edit podman.service`, and `systemctl --user edit podman.service` for the user) stops that.
- **The proxy lists itself**, as `headquarter-containers-<uid>`.

#### Both Engines

- **Logs.** A device that shares no container logs can remove the `logs` lines of `haproxy.cfg`, since a container's output can hold secrets too.

`scripts/containers-proxy-check.sh` runs the shipped configuration against a real Docker, and `scripts/containers-proxy-podman-check.sh` runs the unit against rootful and rootless Podman and reads both with the agent.

### Logs

Log sources (#36) are catalog fields of the Personal class, so they start off on a device someone else enrolled and its owner shares each one, with a minimum level (Info And Above by default) and the days the hub keeps it. Log files are paths: the config's `paths` is the ceiling, an administrator adds a pattern on the hub, and the owner shares it. The hub asks for no log source while it has no log store (`VICTORIALOGS_URL`). The agent reads every 60 seconds while any source is shared, and the poll's wait ends then, so the loop still sleeps in one socket read.

- **Levels.** Each line carries `debug`, `info`, `warning` or `error`. The journal and logread filter by syslog priority on the device (0 to 3 is error, 4 warning, 5 and 6 info, 7 debug), so lines below the minimum are never read. Container and file lines take the level a line names where programs write it, `level=warn` or a word such as `ERROR`, `[debug]` or `warn:` at its start behind the time (words further in do not count), else `info` (`warning` for a container's standard error); lines below the minimum are dropped before buffering.
- **No history.** A source starts at its end when it is shared and again whenever it is shared after being off, and positions live in memory, so a restart starts every source at its end and no line is sent twice. Lines written while the agent was stopped are not sent.
- **`logs.journal`** runs `journalctl --output=json --priority=0..N`, after the cursor of the last entry read, at most 2048 entries and 8 MiB per read. An entry over 64 KiB is skipped, and when a full read ends more than five minutes back the agent jumps to the present; the log says how many lines are missing. Lines carry `pid` and `unit`. Reading the system journal needs the `systemd-journal` group, which the service unit adds (`SupplementaryGroups`); without it `journalctl` sees only the agent's own entries. The output of containers whose engine logs to the journal (Podman's default) is left out: it is shared as `logs.podman` or `logs.docker`, or not at all.
- **`logs.logread`** runs `logread -t` (the ring buffer of `logd`) and keeps the newest time it sent and how many lines carried it, since `logread` has no cursor. Lines carry `pid`.
- **`logs.docker`, `logs.podman`** read `GET /containers/{id}/logs?timestamps=1&since=` for each running container of each shared engine, on the endpoints of Containers (the [shipped proxy](#container-proxy) passes it). Lines carry the container's name and, as `app`, its app (the `headquarter.app` label), so the hub can show an app's logs (#99). An engine no endpoint serves is unavailable. An endpoint that does not answer does not hold the others back. Podman gives times in whole seconds. What a Quadlet container wrote after the last read goes with the container when its service stops.
- **Files** are expanded one component at a time (at most 64 files per pattern) and resolved through links; a file whose resolved path no longer matches the pattern is skipped, so a link cannot lead outside an allowed folder. Files are followed by inode and offset like `tail -F`: a replaced or shorter file (rotation) is read from its start, a file that appears later from its start, at most 256 KiB per file per read. A last line without its newline waits for the next read. The service reads with `ProtectSystem=strict`, so it sees `/var/log` read-only; files readable only by `adm` need that group added in a drop-in (`systemctl edit headquarter-agent`, `SupplementaryGroups=systemd-journal adm`). Phones have no paths (ADR-013).
- **Buffer (#52).** Lines wait in RAM in a ring of `log_buffer` bytes (64 KiB on OpenWrt, 1 MiB elsewhere), apart from the sample buffer, so a log burst never pushes out metrics. When it is full the oldest lines go; the next batch carries `dropped`, the count since the last batch the hub took, and the hub logs it. Nothing is written to flash. Batches hold at most 2048 lines and are gzipped like reports.
- **Measured** only in tests and against VictoriaLogs 1.56 on x86_64 on 2026-12-19. Memory and CPU on a real router with logs on are not measured yet.

### OpenWrt Changes

The `changes` module (feature `router`) carries out `dns.servers`, `hosts.entries` and `routes.static` on OpenWrt, and the `names` module `tailnet.refresh`. Unlike the collectors it starts processes: `uci`, `ubus` and `/etc/init.d/dnsmasq`, each killed after 30 seconds. While one runs, two short-lived threads read its output so a large answer cannot stall it; the agent's own thread waits.

- **Through uci only.** Edits are staged with `uci -c /etc/config -t /var/run/headquarter-agent/uci`, the agent's own save directory, then committed with `uci commit`. A failed edit reverts the staged ones, so nothing is committed half done. A package with edits staged by someone else in `/tmp/.uci` (`uci set` without `commit`) is not changed, because `uci commit` would commit those too; the change fails with a reason that says so. LuCI stages its edits per session elsewhere and is not affected.
- **Reload.** `dhcp` changes run `/etc/init.d/dnsmasq reload`; `network` changes run `ubus call network reload`. netifd's reload applies only what changed, so interfaces, WireGuard included, stay up.
- **Read back.** After the reload the committed file is read again and compared with the change. A static route must also appear in the kernel's table (`/proc/net/route`, `/proc/net/ipv6_route`) with its gateway within 5 seconds, or disappear after a remove. A route saved while its interface is down fails with `saved, but the route is not in the routing table; is lan up?`; the saved route stays and comes up with the interface. A change that is already in place changes nothing and is applied.
- **`dns.servers`** replaces the plain upstream `server` entries of the first `dnsmasq` section and sets `noresolv`, so dnsmasq stops using the uplink's servers. Domain-specific entries (`/example.com/10.0.0.1`) stay. An empty list removes the upstream entries and `noresolv`.
- **`hosts.entries`** keeps `domain` sections of `/etc/config/dhcp` (LuCI's Hostnames), one per name and address family, names compared without case. `put` changes the address of the entry of the same family or adds one; `remove` deletes every entry of the name. A name that belongs to a static DHCP lease (a `host` section) fails: the lease is changed where it is kept.
- **`routes.static`** keeps `route` (IPv4) and `route6` (IPv6) sections of `/etc/config/network`, one per target, written as CIDR with host bits cleared. The interface may be an OpenWrt interface name (`lan`, `wg0`) or the Linux device of one (`br-lan`). Without one, the agent asks `ubus call network.interface dump` for the interface that is up and has the gateway on one of its subnets.
- **`tailnet.refresh`** (module `names`) runs `/usr/sbin/ztnet refresh` on a router with ZTNET's network component, which reads the tailnet's device names for the LAN now instead of at ZTNET's `names_refresh` interval. The module is there only when ZTNET's command is installed when the agent starts, so a router without ZTNET shows the capability as Not Supported.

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

Release binaries (below) on 2026-12-19 after #36 (log sources), from CI, nightly-2026-12-18, default features. The update verifier and updater (#31) added 120 to 190 KiB stripped; the log sources and buffer added 74 to 112 KiB (about 30 KiB with `xz -9e`):

| Target | Stripped | `xz -9e` | Size budget |
| --- | --- | --- | --- |
| `x86_64-unknown-linux-musl` | 2264 KiB | 799 KiB | 2380 KiB |
| `aarch64-unknown-linux-musl` | 1805 KiB | 737 KiB | 1900 KiB |
| `armv7-unknown-linux-musleabihf` | 1528 KiB | 636 KiB | 1605 KiB |
| `mipsel-unknown-linux-musl` | 2296 KiB | 728 KiB | 2410 KiB |
| `mips-unknown-linux-musl` | 2294 KiB | 714 KiB | 2410 KiB |

The x86_64 musl release binary on 2026-12-19, in the same container: `sample` holds 1.2 MiB (`VmHWM`, one thread) after reading every default field once, and the `.deb` is 662 KiB to download and 1968 KiB installed.

Not measured here: memory of the musl builds during the TLS loop, and anything on real servers and routers (including boot entropy waits on MIPS); real router hardware is #14. The context switch count under gVisor is a weak signal.

## Release Builds

Release binaries follow ADR-007 and ADR-012. `scripts/agent-build.sh <target>` builds one static musl binary with the `agent` Cargo profile (`opt-level = "z"`, LTO, one codegen unit, stripped) on the pinned nightly, a standard library built with `optimize_for_size`, immediate abort on panic, Zig as the linker through cargo-zigbuild, and the dependency list embedded by cargo-auditable. MIPS links as static non-PIE. ARMv7 uses Thumb-2 instructions to fit its size budget. Source, Cargo and toolchain paths are remapped, so two checkouts build the same bytes.

| Script | Does |
| --- | --- |
| `scripts/agent-build.sh <target>` | Builds and prints the binary's path (a Windows target on Windows, in Git Bash; a macOS target on a Mac); installs the pinned nightly with `rust-src` when missing |
| `scripts/agent-size.sh <target> <binary>` | Fails when the binary is over its target's budget |
| `scripts/agent-smoke.sh <target> <binary>` | Enrolls against a stand-in TLS hub under qemu-user: the handshake with the pinned key must work, and a wrong pin must be refused |
| `scripts/agent-release.sh <version> <binaries> <output>` | One tarball per ISA (binary and LICENSE), the packages below, with `ENABLE_EXE=true` also the Windows programs, with `ENABLE_DMG=true` the macOS packages, `release.json` with each file's SHA-256 and size, `SHA256SUMS` |
| `scripts/agent-sign.sh <output>` | Signs `release.json` with minisign, checks the signature against a key in `packages/protocol/release.pub`, and writes `SHA256SUMS` over every file `release.json` names, the manifest, its signature and the SBOM |

Locally they need rustup, `cargo install --locked cargo-zigbuild cargo-auditable`, Zig (`pip install ziglang` works), and for the smoke test `openssl`, `python3` and `qemu-user`.

**Pull requests.** The `Agent <target>` jobs of the code quality workflow build, size-check and smoke-test every target when the agent, the protocol crate, the workspace manifests or these scripts change. A binary over its budget fails the pull request. Raise a budget in `scripts/agent-size.sh` only on purpose, in the pull request that needs it, and say why.

**Windows and macOS are switched off** until shortly before the first release, because their runners are slow and scarce. Their checks and release files need a GitHub repository variable set to `true`: `ENABLE_EXE` for Windows, `ENABLE_DMG` for macOS on Apple silicon and Intel. The code is kept working meanwhile: a change to it is type-checked for those targets from Linux where that is possible, and the pull request says what did not run.

**Releases.** Pushing a tag `v<version>` that matches the workspace version runs `.github/workflows/agent-release.yml`: every target is built twice in separate jobs and the release fails if the two builds differ, including what the macOS packages hold; then a job in the `release` environment assembles, adds a CycloneDX SBOM, signs, attests build provenance and the SBOM, and publishes a GitHub Release with the tarballs, `release.json`, `release.json.minisig`, the SBOM and `SHA256SUMS`. Check a download with `minisign -Vm release.json -p release.pub`, `sha256sum -c SHA256SUMS` and `gh attestation verify <file> --repo host39/headquarter`.

Before the first release the owner sets up the key (ADR-012 leaves the choice between this default and signing offline open):

1. `minisign -G -W -p release.pub -s release.key` on a trusted machine (`-W` leaves the key unencrypted, so CI needs no password).
2. Replace the comment line in `packages/protocol/release.pub` with the key line of `release.pub` (one key per line; a second line during a key change). The agent and the hub compile it in, so only releases signed by it install. Until then an agent trusts no release and refuses every update.
3. In the repository settings, create the `release` environment with required reviewers and tag rule `v*`, and add the text of `release.key` as its secret `AGENT_RELEASE_KEY`. Keep an offline copy of the key.

Releases also carry the Linux packages and the OpenWrt packages below, built from the same binaries, and the Windows programs and macOS packages, each built on its own system.

## Linux Packages

[ADR-012](../../docs/adr/012-agent-packaging-signing-and-updates.md) picks a `.deb` for Debian, Ubuntu and Raspberry Pi OS and a tarball for other distributions with systemd. Both install the same files from `packaging/linux`:

| File | Installed as | Purpose |
| --- | --- | --- |
| `headquarter-agent.service` | `/usr/lib/systemd/system/` (tarball: `/usr/local/lib/systemd/system/`) | The hardened service |
| `headquarter-agent-update.service`, `.path` | the same | The root updater (see Updates) and its trigger, which starts it when the agent leaves `/var/lib/headquarter-agent/update/request.json` |
| `headquarter-agent-smart.service`, `.timer` | the same | The root unit that asks the disks for their health, off until you enable the timer (see Disk Health) |
| `headquarter-agent-user-services.service`, `.timer` | `systemd/user/` | The opt-in [rootless service status](#rootless-service-status) exporter |
| `sysusers.conf` | `sysusers.d/headquarter-agent.conf` | System user and group `headquarter-agent` |
| `tmpfiles.conf` | `tmpfiles.d/headquarter-agent.conf` | `/etc/headquarter-agent` (`0750 root:headquarter-agent`) and `/var/lib/headquarter-agent` (`0700`, the agent's) |
| `config.example.json` | `/usr/share/doc/headquarter-agent/` (tarball: beside `install.sh`) | A config to start from |
| `deb/postinst`, `prerm`, `postrm` | `.deb` only | Create the user and directories, restart on upgrade, stop on remove; purge deletes the config and the device identity |
| `install.sh` | tarball only | Installs under `/usr/local`; `--uninstall` removes it again and keeps config and identity |

`scripts/agent-deb.sh <version> <target> <binary> <output>` builds the `.deb` (`amd64`, `arm64`, `armhf`) with `dpkg-deb`; times follow `SOURCE_DATE_EPOCH`, so it rebuilds byte for byte. `scripts/agent-release.sh` calls it and lists each package in `release.json` as kind `deb` with its Debian architecture. The package's homepage makes the agent list itself under `apps.host39`.

The 64-bit Linux `.deb` and tarball installers include the Palladium read adapters. To enable an adapter, set its socket in `/etc/headquarter-agent/config.json`, give the `headquarter-agent` system user the corresponding Palladium read grant, and restart the agent. The example configuration omits the socket settings. ZTNET installs the same `.deb` when its release pins that package.

### Install

```sh
sudo apt install ./headquarter-agent_<version>_amd64.deb      # or: tar xzf ...; sudo ./install.sh
sudo install -m 0640 -g headquarter-agent config.json /etc/headquarter-agent/config.json
sudo -u headquarter-agent headquarter-agent sample             # what this device would share
sudo -u headquarter-agent headquarter-agent enroll < token     # the token from the portal
sudo systemctl enable --now headquarter-agent
```

Enroll as the `headquarter-agent` user so the key and state belong to it. The service does not start before enrollment (`ConditionPathExists` on `state.json`). The reporting cadence is the interval the owner sets in the portal; `interval` in the config is the shortest one this device accepts.

### Hardening

The agent runs as its own user with an empty capability set, `NoNewPrivileges`, a read-only file system except its state directory (`ProtectSystem=strict`), private `/tmp` and `/dev`, no kernel tunables, modules, logs, clock or hostname, `AF_INET`, `AF_INET6`, `AF_UNIX` and `AF_NETLINK` sockets only, the `@system-service` system calls without `@privileged` and `@resources`, and no writable executable memory. `systemd-analyze security` rates it 1.4 (systemd 255). What the collectors need from #28, measured by running `sample` inside and outside the unit's sandbox:

- No capability. Reading `/proc`, `/sys`, `/etc` and the dpkg database, the rtnetlink address dump and `statvfs` work as an ordinary user, and `interface` (`SO_BINDTODEVICE` on an unbound socket) needs none since Linux 5.7.
- `ProtectHome=read-only` instead of `yes`, which would hide the `/home` file system from `health.disk`.
- No `ProcSubset=pid`, which would hide `/proc/stat`, `/proc/meminfo` and `/proc/loadavg`; `ProtectProc=invisible` still hides other processes.
- No `PrivateNetwork`, which would cut the hub off and hide the interfaces.

On pull requests the x86_64 agent job installs the `.deb` and the tarball on the runner with `scripts/agent-install-check.sh`: it checks the user and directories, `systemd-analyze verify`, an exposure budget of 2.0, that the unit stays down before enrollment, that the sandbox reads the same fields and disks as an unsandboxed run, and that purge and `--uninstall` clean up.

## OpenWrt Package

[ADR-012](../../docs/adr/012-agent-packaging-signing-and-updates.md) picks apk-tools 3 packages in a signed feed for OpenWrt 25.12 and later. `scripts/agent-apk.sh <version> <target> <binary> <output>` builds one package per OpenWrt package architecture of the binary's ISA, each with the same static binary, using `apk mkpkg` from a pinned Alpine 3.23 image (OpenWrt's own apk has no `mkpkg`). Packages rebuild byte for byte from the same inputs.

| ISA | OpenWrt architectures |
| --- | --- |
| `x86_64` | `x86_64` |
| `aarch64` | `aarch64_generic`, `aarch64_cortex-a53`, `aarch64_cortex-a72`, `aarch64_cortex-a76` |
| `armv7` | `arm_cortex-a7_neon-vfpv4`, `arm_cortex-a7_vfpv4`, `arm_cortex-a9_vfpv3-d16`, `arm_cortex-a9_neon`, `arm_cortex-a15_neon-vfpv4` (cores with the VFP the hard-float target uses) |
| `mipsel` | `mipsel_24kc`, `mipsel_74kc` |
| `mips` | `mips_24kc` |

| File from `packaging/openwrt` | Installed as | Purpose |
| --- | --- | --- |
| `headquarter-agent.init` | `/etc/init.d/headquarter-agent` | procd service: respawn after 5 seconds on a crash, `no_new_privs`, restart on a config change; does nothing until enrolled |
| `headquarter-agent-update.init` | `/etc/init.d/headquarter-agent-update` | The updater (see Updates) as a procd service of its own; starts only when an update request waits in the spool |
| `headquarter-agent.config` | `/etc/config/headquarter-agent` (`0600`) | The UCI config and device policy |
| `keep.d` | `/lib/upgrade/keep.d/headquarter-agent` | Keeps the config, `/etc/headquarter-agent` (key and state), the feed key and feed line across `sysupgrade` |
| `post-install`, `post-upgrade`, `pre-deinstall` | package scripts | OpenWrt's `default_postinst` and `default_prerm`: enable and start, restart on upgrade, stop and disable on removal |

The package also carries `/lib/apk/packages/headquarter-agent.list` and `.conffiles`, which those helpers and `sysupgrade` read. Signed packages (with `AGENT_APK_KEY`, an EC P-256 key) also install the feed's public key as `/etc/apk/keys/headquarter-agent.pem` and the feed line `/etc/apk/repositories.d/headquarter-agent.list`, so `apk upgrade` finds the next release. Removing the package keeps the config and the device identity; delete `/etc/headquarter-agent` to forget the device.

The agent runs as root on OpenWrt: reading WireGuard peers needs `CAP_NET_ADMIN`, and the write capabilities (#30) commit UCI files under `/etc/config` and call `ubus call network reload`, which ubus's ACLs allow root. Splitting reads and writes across two users would need a second process and ubus ACL files for one user's sake on a device with a few megabytes of flash, so the agent stays one root process; every change still needs the device policy and the owner policy.

### Install

```sh
wget -O /tmp/headquarter-agent.apk <release URL>/headquarter-agent_<version>_<arch>.apk
wget -O /etc/apk/keys/headquarter-agent.pem https://host39.github.io/headquarter/openwrt/headquarter-agent.pem
apk add /tmp/headquarter-agent.apk                     # checks the signature against the key
apk add headquarter-agent                              # so `apk upgrade` takes later releases
uci set headquarter-agent.agent.hub='192.168.1.10:3443' && uci commit headquarter-agent
headquarter-agent sample                               # what this router would share
headquarter-agent enroll < /tmp/token                  # the token from the portal
service headquarter-agent start
```

`apk --print-arch` names the router's architecture. Installing a file makes apk keep exactly that package, so repeat `apk add headquarter-agent` after every installation from a file. The updater does this itself. After a firmware upgrade with `sysupgrade`, the config, identity, feed key and feed line stay, so `apk update && apk add headquarter-agent` brings the agent back without enrolling again. Whether attended sysupgrade (`owut`, ASU) carries a package from a third-party feed into its image was not tested; if the agent is gone afterwards, the same two commands restore it.

### Feed

`scripts/agent-feed.sh <packages> <feed>` puts packages into `<feed>/25.12/<arch>/`, keeps the two newest versions per architecture, and writes a `packages.adb` index signed with the same key (`apk mkndx`, which also refuses a package not signed by it). The release workflow builds the feed from the new release and the previous one and deploys it to GitHub Pages at `https://host39.github.io/headquarter/openwrt/`.

Before the first release the owner adds a second secret to the `release` environment, `AGENT_APK_KEY`, made with `openssl ecparam -name prime256v1 -genkey -noout -out feed.key`, and sets the repository's Pages source to GitHub Actions. The release fails at Assemble without the key.

### Checks and Measurements

`scripts/agent-openwrt-check.sh <apk> <newer apk>` installs an `x86_64` or `mips_24kc` package in the matching `openwrt/rootfs` 25.12 image (`mips_24kc` under QEMU): files and modes, the service enabled but not started before enrollment, `status` and `sample` reading the UCI config (a typo refused, only listed fields reported, a DHCP host and a lease found), an upgrade that keeps a changed config, a removal that keeps the identity, and that `apk upgrade` takes a newer package from a feed after an installation from a file. As root on a kernel with WireGuard it also reads the peers of a throwaway interface from the container. The x86_64 and mips agent jobs run it on pull requests.

Measured on 2026-12-19 with that script and the release build of this change:

| Target | Binary | `.apk` download | Installed | Binary on a JFFS2 overlay (zlib per 4 KiB page, estimated) |
| --- | --- | --- | --- | --- |
| `mips_24kc` | 1858 KiB | 802 KiB | 1860 KiB | about 930 KiB |
| `x86_64` | 1942 KiB | 954 KiB | 1944 KiB | about 1090 KiB |

`sample` on x86_64 inside the OpenWrt root file system peaked at 1.1 MiB (`VmHWM`), one thread. The mips figure under QEMU (7.3 MiB) counts the emulator and is not the router's.

Not measured: anything on real router hardware. Routing throughput with WireGuard running beside the agent, RAM on a 32-bit router, boot entropy waits, the real overlay use on JFFS2 or UBIFS, and `sysupgrade` itself still need one ath79 or MT7621 router and one ARM router; the acceptance check of #14 stays open until then.

## Windows

[ADR-017](../../docs/adr/017-windows-agent.md) ships one program per architecture, `headquarter-agent-<version>-x64.exe` and `-arm64.exe`, for Windows 10, Windows 11 and Windows Server from 2019. It is **not code signed**. Windows warns when it is opened with a double-click, and computers with Smart App Control turned on do not run it at all.

### Install on Windows

In PowerShell, opened with Run as Administrator, in the folder of the download:

```powershell
Get-FileHash .\headquarter-agent-<version>-x64.exe      # compare with SHA256SUMS of the release
Unblock-File .\headquarter-agent-<version>-x64.exe
.\headquarter-agent-<version>-x64.exe install --hub 192.168.1.10:3443

$agent = "$env:ProgramFiles\headquarter-agent\headquarter-agent.exe"
& $agent sample                      # what this computer would share
& $agent enroll                      # paste the token, then Enter, Ctrl+Z, Enter
Start-Service headquarter-agent
```

`install` run again with a newer program updates it in place and keeps the config and the enrollment.

| Place | Content |
| --- | --- |
| `C:\Program Files\headquarter-agent` | The program, and the one before it as `.old` |
| `C:\ProgramData\headquarter-agent\config.json` | The config; the agent can read it, only administrators can change it. Run `Restart-Service headquarter-agent` after a change |
| `...\state` | The device key and state |
| `...\log\agent.log`, `...\update.log` | Logs of the agent and the updater, in UTC. At 1 MiB a log becomes `.old` and a new one starts |
| `...\update`, `...\updater` | Downloads of the agent, and the updater's own copies |

Only administrators, the system and the agent's own account can open `C:\ProgramData\headquarter-agent`.

### Services and Fields

`headquarter-agent` runs as the virtual account `NT SERVICE\headquarter-agent`, which owns nothing else, with no privilege beyond walking folders. `headquarter-agent-update` runs as the system and only while an update installs; the agent's account may start it and see its state.

`health.load`, `health.temperature`, `net.tailnet`, `containers.list` and every log source are Not Supported on Windows. `apps.host39` lists programs installed for all users whose entry names a homepage under `https://github.com/host39/`.

### Remove From Windows

```powershell
& "$env:ProgramFiles\headquarter-agent\headquarter-agent.exe" uninstall
Remove-Item -Recurse "$env:ProgramFiles\headquarter-agent", "$env:ProgramData\headquarter-agent"
```

The second line also deletes the device's identity.

### Checks and Measurements on Windows

`scripts/agent-computer-check.sh <release binary> <target>` installs the program on a throwaway Windows machine and tries it against a stand-in hub: enrollment, the shared fields and no others, who may open the data folder, a restart, a crash, an update, a rollback and the removal. The Windows jobs run it on pull requests, on Intel and ARM, [while they are switched on](#release-builds).

The release build, idle for a minute after a report:

| Measured on 2026-12-23 | x64, Windows Server 2025 | arm64, Windows 11 |
| --- | --- | --- |
| Program | 1803 KiB (739 KiB with `xz -9e`) | 1613 KiB (647 KiB) |
| Memory, private | 1.9 MiB | 2.4 MiB |
| Memory, working set | 10.9 MiB | 12.9 MiB |
| Processor time in the minute | 16 ms | 16 ms |
| Threads | 6 | 7 |

Not tried: a real computer, a laptop's battery, and what Windows shows for an unsigned download.

## macOS Package

[ADR-018](../../docs/adr/018-macos-agent.md) ships one package per architecture for macOS 13 and later, `headquarter-agent-<version>-arm64.pkg` (Apple silicon) and `-x86_64.pkg` (Intel). It is **not signed or notarized**, so a double-click on a downloaded package is refused. Install it in Terminal.

### Install on macOS

```sh
shasum -a 256 headquarter-agent-<version>-arm64.pkg         # compare with SHA256SUMS of the release
sudo installer -pkg headquarter-agent-<version>-arm64.pkg -target /
echo '{ "hub": "192.168.1.10:3443" }' |
  sudo install -m 0640 -g _headquarter-agent /dev/stdin /etc/headquarter-agent/config.json

agent=/opt/headquarter-agent/bin/headquarter-agent
sudo -u _headquarter-agent $agent sample                    # what this Mac would share
sudo -u _headquarter-agent $agent enroll                    # paste the token, then Enter, Ctrl+D
sudo launchctl kickstart system/com.host39.headquarter.agent
```

macOS shows once that a background item was added. Turning it off under System Settings, General, Login Items & Extensions stops the agent.

| File from `packaging/pkg` | Installed as | Purpose |
| --- | --- | --- |
| `com.host39.headquarter.agent.plist` | `/Library/LaunchDaemons/` | The agent, as the hidden user `_headquarter-agent`; ends quietly until configured and enrolled |
| `com.host39.headquarter.agent.update.plist` | `/Library/LaunchDaemons/` | The root updater (see Updates), started when the agent leaves a request and with the Mac |
| `scripts/preinstall`, `scripts/postinstall` | package scripts | Create the user, folders and log folder, load both daemons, restart the agent on an upgrade |
| `uninstall.sh` | `/opt/headquarter-agent/bin/` | Removes the agent; with `--purge` also the config, identity, logs and user |

The program is `/opt/headquarter-agent/bin/headquarter-agent` and its log `/var/log/headquarter-agent/agent.log`, in UTC; at 1 MiB it becomes `.old` and a new one starts. After a change of the config, run `sudo launchctl kickstart -k system/com.host39.headquarter.agent`.

`health.temperature`, `net.tailnet`, `containers.list` and the system log are Not Supported on macOS. `apps.host39` lists the host39 apps in `/Applications`.

### Checks and Measurements on macOS

`scripts/agent-pkg.sh <version> <target> <binary> <output>` builds the package with `pkgbuild`, on a Mac. `scripts/agent-computer-check.sh <release binary> <target>` does on a throwaway Mac what it does on Windows, with the package.

The macOS jobs run it on pull requests, on Apple silicon and Intel, [while they are switched on](#release-builds). The release build, idle for a minute after a report:

| Measured on 2026-12-23 | Intel, macOS 15 | Apple silicon, macOS 15 |
| --- | --- | --- |
| Program | 1833 KiB (654 KiB with `xz -9e`) | 1439 KiB (612 KiB) |
| Memory, resident | 3.5 MiB | 5.2 MiB |
| Processor time in the minute | under 10 ms | 20 ms |
| Threads | 1 | 1 |

Not tried: a real Mac, a MacBook's battery, and what macOS shows for an unsigned download.

## Updates

`agent.update` (#31, [ADR-012](../../docs/adr/012-agent-packaging-signing-and-updates.md)) moves a device to a newer signed release. An administrator sends it like any command, so the device policy, the owner policy, Read Only and Ask Me apply; the hub refuses it unless the release is on the hub and newer than the agent's version.

1. The operator imports a release into the hub: `server release <directory>` with `release.json`, `release.json.minisig` and the artifacts. The hub checks the signature against the compiled-in keys and every file against the manifest, stores it in Postgres and keeps the three newest releases. `GET /api/v1/releases` lists them; a device's details say `needsUpdate` when the latest release is newer than its agent.
2. The agent fetches `release.json` and its signature from `/agent/update`, checks the signature with its own compiled-in keys (the hub holds no key and cannot forge one), picks the artifact for its install (the `.deb` for its Debian architecture, the `.apk` for its OpenWrt architecture, the `.exe` or `.pkg` for its Windows or macOS architecture, else the tarball for its ISA), downloads it and checks its size and SHA-256. A package install also fetches the running release, the copy to roll back to. Then it writes `request.json` into its spool (`/var/lib/headquarter-agent/update`, `/var/run/headquarter-agent/spool` on OpenWrt, `C:\ProgramData\headquarter-agent\update` on Windows, `/var/db/headquarter-agent/update` on macOS), and on Windows starts the updater's service.
3. The updater, a separate root unit that survives the agent's restart, checks the signature, the version and every hash again on its own, keeps the previous release, installs (`dpkg -i`, `apk add --no-network`, `installer -pkg`, or replacing the binary and restarting the service, as on Windows), and waits up to ten minutes for the new agent's first successful poll. If it does not come, it installs the previous release again. It writes `outcome.json` into its state directory, and the agent reports it as the command's result.

On Linux, `Type=exec` lets the agent start offline. After the first authenticated poll returns Active, the main process sends systemd its version, PID and service invocation ID. The updater requires a new running invocation, matching status from that main process and a running executable that matches the installed file. A missing or unverifiable report leads to rollback. The updater ignores the Linux spool marker. The agent still writes it for an older updater already in progress.

The Debian package reloads the unit and restarts the running service. Tarball updates replace only the binary. Before updating a tarball installation with an older unit, refresh `headquarter-agent.service` from the package or set `NotifyAccess=main` in its `[Service]` section, then run `sudo systemctl daemon-reload`. Linux updates require a running systemd service. The updater checks this before installing. OpenWrt, Windows and macOS continue to use the version in the health marker.

A tampered artifact, a signature by another key, an older or equal version and a release without an artifact for the device are refused before anything is installed. The updater never downgrades. Updates are on Linux, OpenWrt, Windows and macOS; `spool` and `updater` in the config move the two directories (the Linux `.path` unit watches the default spool).

## Tests

`cargo test -p headquarter-agent` runs the unit tests and `tests/hub.rs`, which starts the hub's real device listener on in-memory services and drives the agent through enrollment (a wrong pin first), approval, a report, a hub restart on the same port, a device key rotation, and revocation. The collectors are tested against fixture trees of `/proc`, `/sys` and `/etc` in `fixtures/`: `laptop` (Debian with a battery, a wireless mouse battery, CPU and NVMe sensors, WireGuard and Tailscale behind systemd-resolved), `router` (OpenWrt 25.12 with dnsmasq and odhcpd leases, UCI DHCP and firewall config, IPv4 and IPv6 routes, a WireGuard interface, a thermal zone and apk) and `server` (a bare machine missing most sources). Each also reads the real machine once.
