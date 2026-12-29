# Alerts

The hub watches what devices report and tells you when something is wrong (#167, [ADR-019](./adr/019-alerts.md)). The built-in rules need no setup. The portal's Alerts screen lists open alerts and the history of the last 90 days. Push messages and email start once you name where they go.

## Before You Start

- **Report every minute.** A new device reports every 15 minutes, and no alert can come sooner than the report it needs. As the owner of a server, set Report Every to 1 Min on its Permissions tab. A rule that needs several readings waits for them whatever the interval.
- **Share the fields.** A rule sees only what the owner shares ([ADR-010](./adr/010-consent-and-permission-model.md)). Containers and Services are Personal, so they start off on a device that someone else enrolled.
- **Turn on disk health.** Reading SMART needs root, so it is a separate unit that starts off ([Disk Health](../apps/agent/README.md#disk-health)).
- **Report rootless systemd services.** An opted-in user's timer supplies read-only status for `service-failed` and `service-restarts`. Use `user:<uid>/<service-name>` to match a specific user service in a rule. See [Rootless Service Status](../apps/agent/README.md#rootless-service-status).
- **Run scheduled jobs from systemd timers.** The agent sees a job only as a systemd service. A failure of a plain cron job stays invisible.

## Built-In Rules

| Rule | Raises an alert when | Severity |
| --- | --- | --- |
| `device-offline` | A device made no contact for 5 minutes | Critical |
| `portable-offline` | A device with a battery made no contact for 24 hours | Warning |
| `memory-high`, `memory-critical` | Memory use is above 70% for 10 minutes, above 85% for 3 | Warning, Critical |
| `cpu-high`, `cpu-critical` | CPU use is above 70% for 10 minutes, above 85% for 3 | Warning, Critical |
| `load-high` | The 5 minute load is above 2 for 15 minutes | Warning |
| `swap-high` | Swap use is above 50% | Warning |
| `cpu-temperature` | A CPU sensor is above 60 °C for 2 minutes | Warning |
| `disk-full` | A file system is more than 85% full | Critical |
| `inodes-full` | A file system has used more than 90% of its inodes | Critical |
| `disk-health` | A disk fails its own check, has sectors it cannot read, or stopped answering | Critical |
| `service-failed` | A systemd service failed, scheduled jobs included | Critical |
| `service-restarts` | A systemd service restarted 5 times in 5 minutes | Warning |
| `container-stopped` | A container is not running for 10 minutes | Critical |
| `container-unhealthy` | A container's own health check fails for 10 minutes | Critical |
| `container-restarts` | A container restarted 5 times in 5 minutes | Warning |

The load limit of 2 suits a small machine. Raise it to about the number of cores on a larger one.

An alert ends when all was well for 5 minutes. It then reads **Recovered**. When the hub can no longer tell, because a disk vanished, the owner stopped sharing the field or the rule was turned off, it reads **No Longer Watched**, which is not good news.

## Rules File

Set `ALERTS_FILE` to a YAML file to change the rules. With Docker Compose, use `/etc/headquarter/alerts.yaml` and create `deploy/apps/alerts.yaml`.

```yaml
rules:
  memory-high:                  # a built-in rule: only what changes
    above: 80
    minutes: 15
  container-stopped:
    skip: [backup, "init-*"]    # containers that run once and stop
  portable-offline:
    enabled: false
  backup-disk-full:             # a rule of your own
    watch: health.disk          # a field of numbers
    above: 95
    only: [/mnt/backup]
    severity: critical          # warning (default) or critical
    devices: [01937c1e-7c3a-7b1e-8000-1d2a3b4c5d6e]
```

| Key | Meaning |
| --- | --- |
| `above` | The limit, for rules about numbers |
| `restarts` | How many restarts within `minutes`, for the restart rules |
| `minutes` | How long it must last, up to a week; 0 is at once |
| `severity` | `warning` or `critical` |
| `enabled` | `false` turns the rule off |
| `devices`, `skip_devices` | Device ids the rule is for, or is not for |
| `only`, `skip` | Mounts, sensors, disks, services or containers by name. A `*` at the end matches any ending |
| `watch` | For a rule of your own: the field of numbers it reads, such as `health.disk` |

The hub reads the file again when it changes. When the file has an error, the last good rules stay in use, the hub logs `api.alerts.rules.invalid`, and the Alerts screen shows the message with its line.

## Push and Email

Push goes through [ntfy](https://ntfy.sh), which has apps for Android and iOS and can run at home. Email goes through any SMTP server. The settings are in [env.md](./env.md#alerts). Send Test Message on the Alerts screen tries every channel.

> **Anyone who knows the topic of a public ntfy server reads your alerts.** They name devices, disks and services. Run your own ntfy with a token, or at least pick a topic nobody can guess.

- One message carries everything that changed since the last one, so an outage is not a flood.
- Critical alerts are sent as urgent. An alert that ends is sent too.
- An alert nobody acknowledged is sent again every day.
- A channel that fails is tried again, up to 30 minutes apart, without holding up the other. After three failures in a row the portal warns administrators.
- The hub cannot tell you that the hub itself is down. Watch `GET /health` from another machine.

## Acknowledge and Silence

- **Acknowledge** says that someone has seen the alert and ends its reminders. The device's owner and administrators can do it.
- **Silence** holds back messages for a rule, a device or both, for up to a year. Alerts are still raised and listed. When the silence ends and the alert is still open, it is sent. Administrators can do it, and the Activity log records it.

## Who Sees What

Administrators see every alert. Everyone else sees those of their own devices. When an owner stops sharing a field, its alerts are deleted with its values. Push messages and emails that were already sent are not.
