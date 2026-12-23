# Apps

Headquarter lists the homelab's apps (#35, #39, #46). The operator defines them in one apps file on the hub, never in the UI: no route creates, changes or deletes an app. Set `APPS_FILE` to its path ([env.md](./env.md)); without it the hub lists no apps.

## The Apps File

```yaml
apps:
  jellyfin:                       # the app's key: 1 to 64 lowercase letters, digits and dashes
    name: Jellyfin
    description: Films and series for the household.
    address: https://media.home.example
    icon: jellyfin                # a built-in icon, or an absolute path to an .svg or .png file
    access: public                # public, signed-in (default), managers or administrators
    health: /health               # a path on the address, or off (default)
    new_tab: true                 # whether Open opens a new tab; default false
    logs:                         # optional: the app's own log lines
      device: 01937c1e-7c3a-7b1e-8000-1d2a3b4c5d6e   # the device id
      source: docker              # docker, podman, journal or file
      container: jellyfin         # docker and podman take container, journal unit, file path
      keep_days: 30               # 1 to 90; default: the device's retention
```

The built-in icons are the files in [apps/web/public/app-icons](../apps/web/public/app-icons), named without `.svg`, such as `immich`, `home-assistant` or `paperless-ngx`. An app with no icon, or a name that is not there, shows its first letter.

An unknown field, a duplicate key or a bad value is an error. The address must be `http` or `https` without a user name or password, since everyone who sees the app sees it. An icon file must be an `.svg` or `.png` of at most 512 KiB; the API serves it to whoever sees the app with `default-src 'none'`, so scripts in an SVG never run.

## Reloads

The hub reads the file every 5 seconds and loads it when it changes, with no restart. When the file cannot be read or has an error, the hub keeps the last good list, logs `api.apps.file.invalid` with the line, and App Configuration shows the message and its line. The hub remembers each app's access level in the database, so a reload that changes one writes an `app.access-changed` Activity log entry with the app, the old level and the new level, also after a restart.

## Who Sees What

| Caller | Apps | Per app |
| --- | --- | --- |
| Signed out | Public | Name, description, address, icon, status, how Open opens |
| Signed-In Users | Public, Signed-In Users | The same, and their own pins |
| Managers | Those, and Managers | The same |
| Administrators | Every app | Also the access level, health check and its last answer, the log source, where it runs and its logs; App Configuration |

An app hidden from a caller does not exist for them: its routes answer `404`. Per-person and per-group visibility are not part of the model (decided 2026-12-18).

## Health

The hub sends `GET` to the address with the health path every minute, at most 16 checks at a time, without following redirects.

| Status | Answer |
| --- | --- |
| Up | 2xx or 3xx within 2 seconds |
| Degraded | 2xx or 3xx slower than 2 seconds, or 4xx |
| Down | 5xx, or no answer within 10 seconds |

HTTPS checks trust Mozilla's root certificates only, so an app behind a self-signed or private certificate shows Down.

## Logs

An app's `logs` entry names its lines on a device: a Docker or Podman container, a systemd unit, or a file pattern as an administrator added it to the device. The device's owner still decides whether that source is shared ([ADR-010](./adr/010-consent-and-permission-model.md)); the entry only names the lines and, with `keep_days`, keeps them for their own number of days instead of the device's. The daily retention job applies it. App Configuration's Logs Kept is the app's `keep_days`, the device default without one, or Off without a log source or without VictoriaLogs.

## Where Apps Run

Administrators see, in each app's `details.containers`, the devices and Docker or Podman containers the app runs in (#99), with each container's engine, name, image, state and restarts. The hub links an app to containers from the latest containers report of each device ([#37](https://github.com/host39/headquarter/issues/37)), in this order:

1. The app's configured container: a `logs` entry with source `docker` or `podman`, its `device` and `container`.
2. Otherwise every container whose `headquarter.app` label is the app's key. Images built from a host39 repository carry their repository name in the same place, so `taskies` links an app with the key `taskies`.
3. Otherwise no link. Container names are never matched, since they collide too easily.

The link is worked out on every read, so it follows a recreated container, a new report and a reloaded apps file at once. A configured container shows `notFound` (Not Found On Device) when the device's latest report has no container of that engine and name, and `unknown` when the device reports no containers the hub may show: the owner does not share `containers.list`, no report came yet, or the device is not enrolled. Only shared values are used ([ADR-010](./adr/010-consent-and-permission-model.md)).

Containers that no app links to are listed for administrators at `GET /api/v1/app-configuration/containers`, so App Configuration can show them and the administrator can add them to the apps file. They never become tiles by themselves: the apps file stays the only source of apps and access levels.

### App Logs

An app's logs are the lines of the containers it links to, from devices whose owner shares Docker or Podman logs ([#36](https://github.com/host39/headquarter/issues/36)); the apps file does not need to repeat the source. When a line arrives, the hub writes the app's key into its `app` field, following the same order as the link, and removes an agent's `app` value that names no app, so a read by app finds exactly its lines. A read also takes the configured container's lines from before the link. `keep_days` still sets how long they stay.

`GET /api/v1/apps/{appKey}/logs` takes `from`, `to`, `minimum`, `search` and `limit` like a device's logs; one read covers at most 91 days. Its `status` explains an empty list:

| Status | Meaning |
| --- | --- |
| `collecting` | At least one device shares the app's container lines |
| `notShared` | Not Shared By Owner: the agent allows container logs, the owner does not share them |
| `sourceOff` | Source Off: the agent's policy does not allow container logs |
| `notLinked` | The app links to no container |
| `off` | Logs Storage Off: the hub has no VictoriaLogs ([ADR-011](./adr/011-metric-and-log-storage.md)) |

`GET /api/v1/apps/{appKey}/logs/stream` sends new lines live as server-sent events: `status` first and when it changes, a `line` for each new line oldest first, and `error` before it ends. Agents send lines about once a minute with the time each was written, so the stream reads the last three minutes every two seconds and sends each line once. A stream stays open for an hour; the hub allows 16 at a time. Each read checks the session again and repeats the access checks, so signing out, a lost role, a sharing change or a reloaded file takes effect on the next one.

Only administrators see where apps run and read app logs, since logs carry personal data. Anyone else gets `403`, and an app hidden from them by its access level answers `404` as everywhere else. The MCP server's `app_logs` tool reads the same lines ([mcp.md](./mcp.md)).

## Routes

| Route | Who |
| --- | --- |
| `GET /api/v1/apps` | Everyone: the apps at their level and below, sorted by name |
| `GET /api/v1/apps/{appKey}` | Whoever sees the app |
| `GET /api/v1/apps/{appKey}/icon` | Whoever sees the app |
| `PUT`, `DELETE /api/v1/apps/{appKey}/pin` | Signed-in people who see the app |
| `GET /api/v1/apps/{appKey}/logs` | Administrators: the lines of the app's containers |
| `GET /api/v1/apps/{appKey}/logs/stream` | Administrators: new lines as server-sent events |
| `GET /api/v1/app-configuration` | Administrators |
| `GET /api/v1/app-configuration/containers` | Administrators: reported containers no app links to |
| `GET /api/v1/settings/logs` | Administrators: Default Log Retention, the size cap and the storage used |
