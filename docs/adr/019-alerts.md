# ADR-019: Alerts

## Status

Accepted (recommended defaults for #167; the owner may still change them)

## Context

Issue #167 asks Headquarter to cover what Monit watches on a server, and to send it by push and email. The hub already receives most of the numbers. The constraints are the consent model ([ADR-010](./010-consent-and-permission-model.md)), an agent without root ([ADR-012](./012-agent-packaging-signing-and-updates.md)), and a hub that is one process on a small machine.

## Decision

### Where Rules Run

- **On the hub, once a minute, on the latest reading of each field.** An agent that judged itself could not report that it is gone. Rules change in one place, and agents stay small.
- **A reading counts once.** A rule with minutes needs readings that stay over the limit for that long. A gap of more than two report intervals starts it again, so an old value never raises an alert.
- **Progress is in memory, alerts are in PostgreSQL.** A restart of the hub starts the minutes again but loses no alert and repeats no message. A device counts as gone only for time the hub was running.
- **An alert ends after 5 minutes of calm,** so a value that swings around its limit is one alert.
- **Not knowing is not recovery.** An alert whose reading vanished ends as No Longer Watched, never as Recovered.

### Rules in a File

The built-in rules carry the limits of the issue. An optional YAML file changes them and adds rules about numbers, like the [apps file](../apps.md): it can be kept in version control and reviewed, and no screen has to edit rules. A PostgreSQL table with an editor in the portal was rejected as more code for something that changes a few times a year.

### New Fields

| Field | Source | Class |
| --- | --- | --- |
| `health.load5`, `health.swap`, `health.inodes` | `/proc` and `statvfs`, without another process | Standard |
| `health.smart` | `smartctl`, see below | Standard |
| `services.list` | `systemctl show`, only services that failed or restarted | Personal: the names say what someone runs |
| `health` of `containers.list` | The status text of the container list, so no inspect request is needed | Personal |

**SMART runs in a root unit of its own,** on a timer that the device's owner turns on. Asking a disk needs `CAP_SYS_RAWIO` or `CAP_SYS_ADMIN`, which the agent must not have. The unit has no network and leaves a file that the agent reads. An answer older than an hour is not reported, because an old Passed would look like good news.

### Channels

- **Push is ntfy.** It is one HTTP request, it has apps for Android and iOS, and it can run at home. Web Push needs a public HTTPS address and a push service of a browser vendor. Firebase needs a Google account and an app per platform.
- **Email is SMTP** through `lettre`. A password is refused without TLS.
- **One message per channel and run** with everything that changed. Each channel remembers what it sent, so one that is down holds up no other and loses nothing.
- **Silences hold back messages, not alerts.** The history stays complete.

## Consequences

- An alert comes no sooner than the device's report. The default interval of 15 minutes is too slow for servers, and the guide says so.
- A failed cron job is invisible until it becomes a systemd timer.
- The hub cannot report its own death. Something else has to watch `/health`.
- Alerts are deleted together with a field the owner stops sharing. Messages that were sent stay where they are.
- Not covered here: alerts about apps that are down and certificates that expire.
