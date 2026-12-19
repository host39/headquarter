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

An unknown field, a duplicate key or a bad value is an error. The address must be `http` or `https` without a user name or password, since everyone who sees the app sees it. An icon file must be an `.svg` or `.png` of at most 512 KiB; the API serves it to whoever sees the app with `default-src 'none'`, so scripts in an SVG never run.

## Reloads

The hub reads the file every 5 seconds and loads it when it changes, with no restart. When the file cannot be read or has an error, the hub keeps the last good list, logs `api.apps.file.invalid` with the line, and App Configuration shows the message and its line. The hub remembers each app's access level in the database, so a reload that changes one writes an `app.access-changed` Activity log entry with the app, the old level and the new level, also after a restart.

## Who Sees What

| Caller | Apps | Per app |
| --- | --- | --- |
| Signed out | Public | Name, description, address, icon, status, how Open opens |
| Signed-In Users | Public, Signed-In Users | The same, and their own pins |
| Managers | Those, and Managers | The same |
| Administrators | Every app | Also the access level, health check and its last answer, and the log source; App Configuration |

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

## Routes

| Route | Who |
| --- | --- |
| `GET /api/v1/apps` | Everyone: the apps at their level and below, sorted by name |
| `GET /api/v1/apps/{appKey}` | Whoever sees the app |
| `GET /api/v1/apps/{appKey}/icon` | Whoever sees the app |
| `PUT`, `DELETE /api/v1/apps/{appKey}/pin` | Signed-in people who see the app |
| `GET /api/v1/app-configuration` | Administrators |
| `GET /api/v1/settings/logs` | Administrators: Default Log Retention, the size cap and the storage used |
