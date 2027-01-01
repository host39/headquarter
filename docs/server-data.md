# Data on the Server

What a Headquarter hub stores, field by field, and who can read it. This page follows the schema and the code as of December 2026. Accounts and sessions are in [RSAuth's page](https://github.com/atb00ker/rsauth/blob/main/docs/server-data.md).

People can store personal app pins in a device-only vault. The hub stores the sealed preference and the RSAuth vault header. RSAuth independently seals account display names at rest. Operators can replace that server key with [the reseal command](./deployment-container.md#replace-the-rsauth-encryption-key). The hub watches thresholds, draws history, shows devices to administrators and applies their commands, so it has to read what devices report. The protection is consent. The owner of a device decides for each field, and an agent never collects a field that is off ([ADR-010](./adr/010-consent-and-permission-model.md)).

## What Devices Report

Standard fields describe the machine and are shared at first. Personal fields describe people or what they do, and are shared at first only if the owner enrolled the device.

| Group | Fields | Class |
| --- | --- | --- |
| Device | Hostname, system, kernel, model, uptime, and on Android whether a screen lock is set | Standard |
| Health | Processor, memory, swap, load, disks with their inodes, disk health with the model, temperatures, battery | Standard |
| Network | Addresses, DNS servers, state of the tailnet | Standard |
| Apps | Names and versions of host39 apps | Standard |
| Containers | Engine, name, image, state, health, restarts | Personal |
| Services | Names of systemd services that failed or restarted | Personal |
| Router | Host entries, routes, leases with MAC address and hostname, VPN peers, firewall zones | Personal |
| Logs | Journal, container logs, system log, and files that an administrator added | Personal |

Location, call logs, contacts, browsing history and [network traffic](./adr/014-no-traffic-logs.md) have no field, so a device cannot send them.

## Fields

| Table | Content | Kept |
| --- | --- | --- |
| `telemetry_latest` | Last value of each field | Until it is replaced or the field is turned off |
| `telemetry_samples` | Raw numbers | 48 hours |
| `telemetry_hourly` | Lowest, highest and average of each hour | 7, 30 or 90 days, as the owner chose |
| Log store (VictoriaLogs) | Lines of logs with device, source, name and level | `LOGS_RETENTION_DAYS` (14), or 1 to 90 days as the owner chose, and at most `LOGS_MAX_MB` |
| `devices` | Name, hostname, owner, platform, address, version, times, policies, log settings | Until the device is deleted |
| `devices.key_hash`, `retired_keys` | Hash of the device's public key | A retired key stays, so that it never enrolls again |
| `firewall_read_grants` | Device, named administrator, read scopes, issuance and optional expiry | Until revoked or cleared by a device or account lifecycle change. An expired grant provides no access |
| `enrollment_tokens` | Name, platform, owner, times. The secret is hashed | Until it is used or expires |
| `commands` | Capability, arguments such as DNS servers, who asked and approved, result | With the device |
| `audit_log` | Who did what to which device, the owner at the time, arguments and changed policies | Entries stay after device or account deletion. Deleting the owner account clears its owner reference |
| `alerts` | Rule, device, what was wrong (such as a mount, service or container name), times, who acknowledged it | 90 days after it ended, or until its field is turned off |
| `alert_notices` | What each channel was sent about an alert, and when | With the alert |
| `alert_silences` | Device, rule, who made it, times | Until it ends |
| `log_deletions` | Log lines that wait to be deleted | Until it is done |
| `app_levels` | Who may see each app | Until changed |
| `app_pins` | A person’s pin choices before that person enables encryption | Until changed, migrated, or the account is removed |
| `app_pin_preferences` | The person’s preference revision and, after sealing, vault key ID, epoch, record version and ciphertext | Until changed, the person explicitly starts over with a new vault, or the account is removed |
| `releases`, `release_files` | Signed programs of the agent. Public | Until deleted |

Everything is readable for the hub. The hub's own private key is a file (`DEVICE_KEY_FILE`) and not in the database. Apps with their addresses are in the apps file.

## Device Activity

The hub records the owner when it writes each device Activity entry. After reassignment, each owner can still read the entries recorded for them while the device exists. The new owner sees the transfer and subsequent entries. A replacement of an hourly entry uses the owner at replacement time.

Administrators can read all entries. Only administrators can read entries for deleted devices and entries without a recorded owner. This includes older entries written before the hub began recording ownership. The migration leaves those entries unassigned because the current owner may have changed.

## Live Firewall Reads

An administrator can request the firewall switch, current enforcement state and status revision from a connected Linux agent that opts in. A device owner who is also an administrator can read its opted-in Policy and Activity. An active device owner can also grant either read to a named administrator. Delegated reads require an interactive sign-in. The default Policy view includes saved and effective rule modes, coverage and workload names. The hub checks the current session, device and authorization revision before dispatch and again before delivery. Palladium independently authorizes the agent's operating-system user for each read.

An interactive owner can list grants at `GET /api/v1/devices/{deviceId}/firewall/grants`. Use `PUT .../firewall/grants/{accountId}` to set the policy, Activity, destination and management scopes and an optional RFC 3339 expiry. Management consent defaults to off and confers no read access. Live management operations are tracked in [#209](https://github.com/host39/headquarter/issues/209). Send the list’s decimal `revision` string with the edit. The response returns the new revision. Use `DELETE .../firewall/grants/{accountId}?revision={revision}` to revoke. An out-of-date revision returns `FIREWALL_GRANTS_CHANGED` and requires a fresh list. Editing grants discards affected policy and Activity state. Grant changes are audited as authorization metadata.

Use `POST /api/v1/devices/{deviceId}/firewall/policy?withDestinations=true` to include destination fields. This requires an interactive administrator session, Policy access and separate `scope.policyDestinations` consent for a delegated reader. Activity destination consent uses `scope.destinations`. Both default-off consents apply only to their own read. Palladium must grant the agent both `policy.read` and `destinations.read` in the same scoped session. Scoped rules supply effective sites. The Agent checks the confirmed export against the saved rule revisions and returns typed destination settings. A staged change can differ from confirmed policy. Daemons that report container coverage reasons or saved image rules expose those through Policy. Image rules apply to repositories and have no live enforcement coverage. Palladium v2 Status does not expose the legacy CLI's damaged and cgroups fields.

The read uses a held long poll and returns on the same mutual TLS connection. The hub keeps the outstanding request in process memory until it completes, expires or is canceled. The process that owns the poll dispatches the read. With [same-host firewall read workers](./env.md#same-host-firewall-read-workers) configured, a forwarder can send Status, redacted Policy and redacted Activity over the verified private Unix socket to the poll owner. This includes redacted Policy with `containerBindings=true` and redacted Activity scoped to a verified container. Destination-bearing Policy and Activity go through the poll owner. If the poll owner is unreachable or has no held poll for the device, the read is unavailable. The read bypasses telemetry, command records, logs and backups. The response uses `Cache-Control: no-store`.

For interactive sessions, the poll owner may keep bounded Policy and Status snapshots in its volatile cache. Process memory is the default. [Valkey](./env.md#firewall-read-cache) is optional. Reuse requires the same enrolled live connection and a fresh Palladium proof of the daemon, applicable read permission, grant generation, cache settings and category revisions. Policy also checks the rules and inventory revisions. Full and redacted Policy queries use separate cache entries and in-flight reads. A Status hit checks the local `status.read` permission, the advertised status operation and the unchanged status revision. Cache hits preserve the original expiry. Use `?refresh=true` on either read endpoint to fetch a fresh snapshot for the requested projection. The hub drops entries after logout, device disconnect or invalidation. Both categories share an 8 MiB hub budget and respect smaller Palladium budgets and each category’s TTL or disablement.

Concurrent requests for the same device from one authorized interactive session can share a live Status or Policy read when they use the same refresh option. A second administrator's request is independent and can return `unavailable` while the device is busy. The hub checks access again before delivering each response. Activity reads advance a live cursor on the device.

For an open Activity view whose first page contained the complete result, send its latest receipt with `repeat_first` to request that page again. Palladium must confirm the same scoped cursor, journal generation, sequence and cache policy, with an empty change batch after retention expiry is applied. A successful repeat keeps the original expiry and returns a fresh receipt. A local cache miss before dispatch returns `unavailable` with the current receipt, which the client can use to continue or close the view. A probe that finds a changed cursor returns `cursor_reset` so the client can start a fresh view. Activity shares the same volatile cache budget and uses its own TTL within the view’s lifetime.

An authorized administrator can open a retained Activity view through `POST /api/v1/devices/{deviceId}/firewall/activity` while the opted-in Linux agent is connected. `start` sends the filter, limit and projection in the request body. Choose `redacted` to leave destination addresses and names out. `with_destinations` requires the agent's separate Palladium `destinations.read` grant. A delegated reader also needs the owner’s destination consent. On each successful page or change batch the response supplies the next one-use receipt. Send it in the request body with `older_page`, `incremental` or `close`. Read older pages before requesting changes.

For container-scoped Activity, get a current binding from Policy with `containerBindings=true`. Include the exact `container` binding (`targetId`, `runtime`, `instance`, `ownerUid` and `incarnation`) in the request body and repeat it for every continuation. Refresh Policy and open a fresh view if the binding changes.

A page marked `recovered: true` means Palladium recovered from storage damage and earlier Activity may be missing. The view and its receipts remain usable.

The Activity view is bound to the browser sign-in, device, grant revision and exact enrolled connection. Its receipts expire within 45 seconds. The hub discards affected receipts and pending reads on sign-out, session revocation, device lifecycle changes or disconnect. Revoking other sessions preserves the current session’s view. Password changes and account access resets through the API discard views and policy state for the affected reader and for views they authorized as a device owner. If `unavailable` includes the same receipt, retry with it. A new connection, a changed grant, a stale receipt or an ambiguous delivery requires a fresh view. The agent keeps Palladium cursors in memory and closes its short-lived session when the view ends. The hub holds receipt and position metadata in memory and may cache a complete first page under the conditions above. Activity responses carry `Cache-Control: no-store`. The hub discards the cached page when the view ends and keeps Activity payloads out of persistent stores and logs.

The Linux Firewall tab offers rule preview when device detail includes `firewallPreview: true`.
The Hub sets this field for an eligible online device when Palladium integration is enabled
and the interactive caller has both Policy read and firewall management permissions.
The browser loads a Policy snapshot to identify the rule. The preview uses the
active rules revision and, for containers, the verified workload incarnation. The Agent
returns its validation result without changing the device. Refresh Policy before previewing
again after a revision or target change. In Containers, the same preview is available for an
explicitly selected workload with a current eligible binding, including a container without a saved rule.

### Agent requirements

The x86-64 and ARM64 Linux packages build the `palladium` feature. A custom build needs the same feature and must enroll as a Linux device. The device must be active on a held poll. Configure absolute Unix socket paths individually for the reads you need.

| Read | Agent configuration key | Palladium local API requirement |
| --- | --- | --- |
| Status | `palladium_socket` | `status.read`. Conditional caching also needs v2 capabilities. |
| Policy | `palladium_policy_socket` | v2 scoped session with `policy.read`, plus rules and workload projections. The destination projection also needs `destinations.read` and the confirmed export operation. |
| Rule preview | `palladium_policy_preview_socket` | v2 scoped session with `policy.manage` and the `validate` operation. |
| Activity | `palladium_activity_socket` | v2 scoped session with `activity.read`. Changes and first-page replay also require advertised `activity_changes`. |

For Policy and Activity, use a Palladium build with the scoped read session API, as in the pinned [Palladium socket fixtures](../apps/agent/fixtures/palladium/README.md). Local access goes through the agent’s operating-system identity and works with Palladium HTTP disabled. The hub dispatches each operation only when the agent advertises that capability.

The agent protocol tests include [Status](../packages/protocol/tests/status_cache.rs), [Policy](../packages/protocol/tests/policy_cache.rs) and [Activity](../packages/protocol/tests/firewall_activity.rs) JSON fixtures. The agent sends its reply on the same enrolled connection with the nonce from the hub’s offer.

An expired device heartbeat without a live local poll returns `offline`. A matching live poll that advertises no support for the requested read returns `unsupportedAgent` for Status and Policy or `unsupported_agent` for Activity. A busy agent or a recent heartbeat without a local poll returns `unavailable`. The local daemon can separately return `stopped`, `denied` or `incompatible`. An invalidated Activity receipt returns `cursor_reset`.

### Hub request examples

`POST /api/v1/devices/{deviceId}/firewall/policy/preview` validates a proposed rule on the enrolled device. It requires an interactive administrator with management access to an active, writable Linux device that opted in. Supply the target, expected rules revision, current container incarnation when applicable, and proposed rule. The serialized preview limit is 48 KiB. Input and output are transient. Every preview uses a fresh live request and returns `Cache-Control: no-store`. Previewing leaves the saved and effective rules untouched.

```json
{"target":{"kind":"container","id":"fixture-container"},"expected_revision":"rule:7","expected_incarnation":"instance:2","rule":{"mode":"limit","sites":["example.test"]}}
```

`POST /api/v1/devices/{deviceId}/firewall/status?refresh=true` and `POST /api/v1/devices/{deviceId}/firewall/policy?refresh=true` request full reads. The response wraps the state and, when available, the `status` or `policy` payload in `data`. Status and Policy return `timedOut` when the Hub's live read or forwarding deadline expires and the caller still has access. A missing or unreachable poll owner returns `unavailable`.
An available Status response looks like this.

```json
{"data":{"state":"available","status":{"on":true,"enforcing":true,"statusRevision":"fixture:status:1"}}}
```

Send this JSON to `POST /api/v1/devices/{deviceId}/firewall/activity` to open a redacted view. The response has `data.result.state` set to `page`, page data in `data.result.activity`, and the next receipt in `data.receipt`.

```json
{"query":{"op":"start","filter":{"kind":"blocked"},"projection":"redacted","limit":25}}
```

For a continuation, replace the example receipt below with the latest receipt returned by the hub.

```json
{"receipt":"AAAAAAAAAAAAAAAAAAAAAA","query":{"op":"incremental","limit":25}}
```

## Where End-to-End Encryption Does Not Apply

| Case | Why |
| --- | --- |
| Telemetry | The hub calculates history, and administrators read what the owner shares |
| Logs | The log store searches them. Lines can contain anything that a program wrote, secrets included |
| Commands | The hub checks them against the policy before a device does |
| Audit log | Several people have to be able to check it |
| [Assistants](./mcp.md) | They read with the rights of the person who connected them |

Between a device and the hub, both sides prove their key with mutual TLS.

## Leftovers and Copies

- Administrators see the hostname the agent gave when it enrolled and the address it connects from on every device, also while its owner does not share Hostname or Addresses: the hub needs both to tell devices apart.
- Turning a field off, in the portal or in the device's own config, deletes its values, samples, history, alerts and log lines. A field the device reports as unavailable, such as a sensor missing at one start, keeps its history. Backups keep them until they are deleted.
- Alerts leave the hub as push messages and email when an administrator sets them up ([alerts.md](./alerts.md)). They carry the device name and what is wrong. The hub cannot take back what it sent.
- Only the signed-in owner can fetch or update their app pin preference. After the portal verifies and confirms the sealed copy, the active plaintext rows are deleted. [Older backups](./deployment-container.md#backups) may contain the legacy pin choices. The hub still decides which apps an account can see.
- When [account mail](./env.md#account-mail) is on, RSAuth stores an account's confirmed email address and records short-lived mail challenges. It stores hashes of challenge codes and link tokens. The configured SMTP service receives the recipient address and message. Sign-in and recovery mail may remain in mailbox or SMTP backups after a challenge expires. See the [pinned RSAuth data inventory](https://github.com/atb00ker/rsauth/blob/3f8c37d8d79d494f0d7d4c15c7aedaaa9554eb99/docs/server-data.md).
- The hub does not search log lines for secrets.
- The request log has the method, path, status and duration of each request, never a body or query.

## Differences From the Design

None found. `audit_log` has no time limit on purpose, which is worth knowing where the law sets one.
