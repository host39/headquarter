# Container Deployment

The [API image](../apps/api/Dockerfile) runs a static Rust server as UID and GID `10001`. The `scratch` image contains only `/server` and a CA bundle. It needs PostgreSQL and an external reverse proxy for HTTPS.

## Build and Run

Build from the repository root after reviewing the embedded SQL in `packages/database/migrations/`.

```bash
docker build -f apps/api/Dockerfile -t headquarter-api .
```

Create the PostgreSQL database first. Store the [API environment](./env.md) outside the repository, for example in a protected `/etc/headquarter/api.env` file. Set `ENVIRONMENT=production`, the [RSAuth secrets](./env.md#accounts-rsauth) `AUTH_OPAQUE_SETUP` and `AUTH_ENCRYPTION_KEY`, and `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER` and `DB_PASSWORD`. Use a hostname reachable from the container. PostgreSQL TLS verification defaults to on in production. For a private CA, mount its certificate read-only and set `DB_SSL_ROOT_CERT` to the path inside the container.

For a reverse proxy running on the host, publish the HTTP port on loopback.

```bash
docker run -d --name headquarter-api --read-only \
  --env-file /etc/headquarter/api.env \
  -v headquarter-data:/data \
  -p 127.0.0.1:3000:3000 headquarter-api
curl --fail http://127.0.0.1:3000/health/ready
```

On first start the server creates the device listener key at `/data/device-key.der` (`DEVICE_KEY_FILE`, [ADR-009](./adr/009-device-enrollment-identity-and-trust.md)). Every enrollment token carries its pin, so keep the `headquarter-data` volume across upgrades and back it up apart from the database: losing the key means enrolling every device again.

Run the probe once the server logs `api.server.listening`. Terminate TLS at the proxy and forward requests to `http://127.0.0.1:3000`. For a proxy in Docker, use a shared private network and forward to `http://headquarter-api:3000` without publishing the port. Keep the API off the public network.

## Migrations

By default (`AUTO_MIGRATE=true`), startup applies pending [migrations](./adr/002-database-migrations-and-seed.md) under a PostgreSQL advisory lock before binding the HTTP port. The database account needs schema migration privileges. Back up persistent data before upgrading. Startup never seeds data or changes roles.

To use an API account without schema privileges, run a one-off command with separate migration credentials before starting each release.

```bash
docker run --rm --read-only --env-file /etc/headquarter/migrate.env headquarter-api migrate
```

This invokes `/server migrate` and exits. Supply the same database and environment settings as the API with a user allowed to apply SQL. Only set `DB_READONLY_USER` and `DB_READONLY_PASSWORD` on this command if you also want to manage the readonly role.

Set `AUTO_MIGRATE=false` in the API environment and grant the runtime user `SELECT` on `_sqlx_migrations` and `auth._sqlx_migrations` (RSAuth's schema, migrated first) alongside its application permissions. This mode requires an exact match between successful migration records and the embedded versions and checksums. Even an empty starter needs the history table created by the manual command. Missing history, a mismatch or a database failure stops startup before the server listens.

## Health Checks

Probe the server from the host or proxy. The runtime image has no shell or HTTP client.

| Probe | Path |
| --- | --- |
| Liveness | `GET /health` |
| Readiness | `GET /health/ready` returns `503` if PostgreSQL becomes unreachable after startup |

On `SIGTERM` the server stops accepting connections, finishes in-flight requests and closes the pool.
