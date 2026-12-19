# Environment Variables

`make setup` copies the sample when the target is missing:

| App | Sample | Target |
| --- | --- | --- |
| API | `apps/api/.env.sample` | `apps/api/.env.local` |

Rust binaries read the process environment only. `scripts/with-env.sh <file> <command>` loads a file first (variables already set in the shell win), which is how `make dev`, `make migrate`, `make seed`, and `make test-db` use `apps/api/.env.local`.

Invalid or missing variables stop the process with a dotted key and every offending name, for example `api.config.env.invalid ENVIRONMENT, PORT`.

## API (`apps/api/.env.local`)

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `ENVIRONMENT` | Yes | none | `local`, `development`, `staging`, or `production` |
| `HOST` | No | `127.0.0.1` | Bind address (`0.0.0.0` in containers) |
| `PORT` | No | `3000` | HTTP port |
| `LOG_LEVEL` | No | `info` | `debug`, `info`, `warn`, or `error` |
| `AUTH_DISABLED` | No | `true` for `local`, else `false` | `true` accepts every request (`NoopTokenVerifier`); `false` uses the configured `TokenVerifier`. Refused in `production` |
| `CORS_ALLOWED_ORIGINS` | No | none | Comma-separated hostnames (`app.example.com`) or suffixes (`.example.com`) browsers may call from. Localhost is always allowed in `local` |
| `AUTO_MIGRATE` | No | `true` | Apply pending migrations before listening. `false` requires [manually applied migrations](./deployment-container.md#migrations) and only verifies their history |
| `DB_HOST` | Yes | none | Postgres host |
| `DB_PORT` | Yes | none | Postgres port |
| `DB_NAME` | Yes | none | Postgres database name |
| `DB_USER` | Yes | none | Postgres username |
| `DB_PASSWORD` | Yes | none | Postgres password (inject from your secret store outside `local`) |
| `DB_SSL` | No | off for `local`, on elsewhere | `true` or `false`; overrides the default |
| `DB_SSL_ROOT_CERT` | No | bundled Mozilla roots | PEM file with the CA that signed the server certificate (for example a cloud provider bundle) |
| `DB_READONLY_USER` | No | none | Set to `readonly` for `make migrate` or `server migrate` to manage the role |
| `DB_READONLY_PASSWORD` | No | none | Set together with `DB_READONLY_USER`. Omit both to skip role management |

With SSL on, connections use `verify-full`: the certificate must chain to a trusted root and match `DB_HOST`.

## Migrate and Seed Binaries

The local `migrate` binary and `server migrate` apply migrations even when `AUTO_MIGRATE=false`. Only these manual commands use the optional `DB_READONLY_*` pair. Avoid passing those credentials to the running API.

The manual commands and `seed` use the database connection settings above. Only `seed` reads `SEED_*` variables.

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `ENVIRONMENT` | Yes | none | `seed` refuses to run in `production` |
| `LOG_LEVEL` | No | `info` | Log level |
| `SEED_DIR` | No | `packages/database/seed` | Root folder that holds seed folders |
| `SEED_SKIP_IF_POPULATED` | No | none | `1` enables `SEED_SKIP_QUERY` |
| `SEED_SKIP_QUERY` | No | none | SQL returning one boolean; `true` skips seed |

## Authentication

| `AUTH_DISABLED` | Behavior |
| --- | --- |
| `true` (default for `local`) | `NoopTokenVerifier`: every route passes; the caller is `dev-user` |
| `false` | `RejectingTokenVerifier` placeholder: returns `401` until you wire a real provider |

For applications that need sign-in, follow [ADR-005](./adr/005-authentication-with-rsauth.md) to integrate rsauth.

Public routes (no token required): `/`, `/health`, `/health/ready`, `/doc`, `/ui`.
