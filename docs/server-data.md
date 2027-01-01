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
| `enrollment_tokens` | Name, platform, owner, times. The secret is hashed | Until it is used or expires |
| `commands` | Capability, arguments such as DNS servers, who asked and approved, result | With the device |
| `audit_log` | Who did what to which device, with the arguments and changed policies | No limit, also after the device or account is deleted |
| `alerts` | Rule, device, what was wrong (such as a mount, service or container name), times, who acknowledged it | 90 days after it ended, or until its field is turned off |
| `alert_notices` | What each channel was sent about an alert, and when | With the alert |
| `alert_silences` | Device, rule, who made it, times | Until it ends |
| `log_deletions` | Log lines that wait to be deleted | Until it is done |
| `app_levels` | Who may see each app | Until changed |
| `app_pins` | A person’s pin choices before that person enables encryption | Until changed, migrated, or the account is removed |
| `app_pin_preferences` | The person’s preference revision and, after sealing, vault key ID, epoch, record version and ciphertext | Until changed, the person explicitly starts over with a new vault, or the account is removed |
| `releases`, `release_files` | Signed programs of the agent. Public | Until deleted |

Everything is readable for the hub. The hub's own private key is a file (`DEVICE_KEY_FILE`) and not in the database. Apps with their addresses are in the apps file.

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
- When [account mail](./env.md#account-mail) is on, RSAuth stores an account's confirmed email address and records short-lived mail challenges. It stores hashes of challenge codes and link tokens. The configured SMTP service receives the recipient address and message. Sign-in and recovery mail may remain in mailbox or SMTP backups after a challenge expires. See the [pinned RSAuth data inventory](https://github.com/atb00ker/rsauth/blob/12f1797cb9300590af40ed2509aa66a38b1f2b4a/docs/server-data.md).
- The hub does not search log lines for secrets.
- The request log has the method, path, status and duration of each request, never a body or query.

## Differences From the Design

None found. `audit_log` has no time limit on purpose, which is worth knowing where the law sets one.
