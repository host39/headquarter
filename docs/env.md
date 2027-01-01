# Environment Variables

`make setup` creates the target from the sample when it is missing (`scripts/env-local.sh`), with new RSAuth secrets:

| App | Sample | Target |
| --- | --- | --- |
| API | `apps/api/.env.sample` | `apps/api/.env.local` |
| Hub deployment | `deploy/env.sample` | `deploy/.env`, created by `deploy/setup.sh` ([container deployment](./deployment-container.md)) |

Rust binaries read the process environment only. `scripts/with-env.sh <file> <command>` loads a file first (variables already set in the shell win), which is how `make dev`, `make migrate`, `make seed`, and the [database tests](../CLAUDE.md#local-checks) use `apps/api/.env.local`.

The hub deployment reads the variables below from `deploy/.env`, except the database connection, `ENVIRONMENT` and the ports, which `deploy/compose.yaml` sets. It adds one variable of its own: `DEVICE_ADDRESS` (default `127.0.0.1`), the host address the device listener is published on.

Invalid or missing variables stop the process with a dotted key and every offending name, for example `api.config.env.invalid ENVIRONMENT, PORT`.

## API (`apps/api/.env.local`)

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `ENVIRONMENT` | Yes | none | `local`, `development`, `staging`, or `production` |
| `HOST` | No | `127.0.0.1` | Bind address (`0.0.0.0` in containers) |
| `PORT` | No | `3000` | HTTP port |
| `LOG_LEVEL` | No | `info` | `debug`, `info`, `warn`, or `error` |
| `WEB_DIR` | No | none (`/web` in the container) | Folder of the built web app (`apps/web/dist`), which the API then serves at `/`. The web dev server needs none |
| `CORS_ALLOWED_ORIGINS` | No | none | Comma-separated origins (`https://app.example.com`, with the port when it is not the default) that browsers may call from. Localhost over HTTP is always allowed in `local` |
| `DEVICE_KEY_FILE` | No | `data/device-key.der` (`/data/device-key.der` in the container) | The hub's device listener key (Ed25519, PKCS#8 DER), created with mode `0600` on first start. Enrollment tokens carry its pin ([ADR-009](./adr/009-device-enrollment-identity-and-trust.md)); keep it out of the database backup and back it up separately |
| `DEVICE_HOST` | No | `0.0.0.0` | Bind address of the device listener, which agents dial with mutual TLS, for example the VPN or LAN address ([device listener](./deployment-container.md#device-listener)) |
| `DEVICE_PORT` | No | `3443` | Port of the device listener; must differ from `PORT` |
| `DEVICE_NETWORKS` | No | loopback, private, shared (`100.64.0.0/10`), link-local and unique local ranges | Comma-separated CIDR ranges the device listener accepts connections from; others are closed before the TLS handshake. `0.0.0.0/0,::/0` accepts every address |
| `AUTO_MIGRATE` | No | `true` | Apply pending migrations before listening. `false` requires [manually applied migrations](./deployment-container.md#upgrades) and only verifies their history |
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

Headquarter uses separate pools for RSAuth and application queries, with up to four connections each. RSAuth waits at most five seconds for a connection and gives each statement ten seconds. Schema preparation uses the application pool.

## Logs

Device logs (#36) are off unless `VICTORIALOGS_URL` names a VictoriaLogs server; a hub without one asks agents for no log source, so low-power hubs run without it ([ADR-011](./adr/011-metric-and-log-storage.md)). VictoriaLogs must run with `-delete.enable` and `-retentionPeriod=90d`: the server deletes what each source keeps for less, the lines of sources an owner stops sharing, and the oldest day while the store is over its cap. [deploy/compose.yaml](../deploy/compose.yaml) has the service under the `logs` profile, on a network of its own with the server.

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `VICTORIALOGS_URL` | No | none (logs off) | VictoriaLogs base URL, `http://host:port` without credentials, on a private network |
| `VICTORIALOGS_PASSWORD` | With the URL | none | Password the server signs in with, as the user `headquarter`. VictoriaLogs takes it from `httpAuth_username` and `httpAuth_password` with `-envflag.enable`, never from its command line. `setup.sh` makes one |
| `LOGS_RETENTION_DAYS` | No | `14` | Days a log source keeps its lines unless its owner chooses 1 to 90 |
| `LOGS_MAX_MB` | No | `1024` | Size cap of the log store in MiB, at least 100; checked every 10 minutes, the oldest day of the device that uses most goes first. With Docker Compose, `LOGS_STORE_MAX_MB` (default `2048`) caps VictoriaLogs itself and has to stay well above this |

## Apps

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `APPS_FILE` | No | none (no apps) | The apps file, such as `/etc/headquarter/apps.yaml`; reloaded when it changes ([apps.md](./apps.md)) |

## Alerts

The built-in rules run without any of these; alerts then show in the portal only ([alerts.md](./alerts.md)).

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `ALERTS_FILE` | No | none (built-in rules) | The rules file, such as `/etc/headquarter/alerts.yaml`; reloaded when it changes |
| `ALERTS_NTFY_URL` | No | none (no push) | The address of an ntfy topic, such as `https://ntfy.example.com/headquarter`. Whoever knows a topic without access control reads it |
| `ALERTS_NTFY_TOKEN` | No | none | Access token of the ntfy server |
| `ALERTS_SMTP_URL` | No | none (no email) | `smtps://user:password@host:465`, or `smtp://user:password@host:587?tls=required` for STARTTLS. Escape special characters in the password (`@` is `%40`) |
| `ALERTS_SMTP_FROM` | With the SMTP URL | none | The sender, `Headquarter <hq@example.com>` |
| `ALERTS_EMAIL_TO` | With the SMTP URL | none | Comma-separated recipients |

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

## Accounts (RSAuth)

People sign in through [RSAuth](https://github.com/atb00ker/rsauth) ([ADR-005](./adr/005-authentication-with-rsauth.md)). Devices use their own credentials ([ADR-009](./adr/009-device-enrollment-identity-and-trust.md)). Hubs use password sign-in by default and can enable account mail. The server never sees the password during web sign-in. These settings follow the [pinned RSAuth configuration](https://github.com/atb00ker/rsauth/blob/12f1797cb9300590af40ed2509aa66a38b1f2b4a/docs/integration.md#4-configure).

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `AUTH_PUBLIC_URL` | Yes | none | The origin people open the hub at, such as `https://hq.example.lan`; plain `http://` only for `localhost`. A sign-in is made for this address, so signing in at any other fails with "Invalid username or password." |
| `AUTH_OPAQUE_KEY` | Yes | none | The OPAQUE server setup. Generate once with `server opaque-setup` (in the container: `docker run --rm --log-driver=none <image> opaque-setup`) and keep it in the secret store; every instance shares it, and changing it without keeping the previous setup makes existing passwords fail |
| `AUTH_OPAQUE_KEY_PREVIOUS` | No | none | The earlier OPAQUE setup during a planned key rotation |
| `AUTH_PASSWORD_MIN_LENGTH` | No | `15` | Minimum length of new passwords in characters, from 8 to 64. Existing passwords can still sign in |
| `AUTH_ENCRYPTION_KEY` | Yes | none | 32 random bytes as base64url (`openssl rand -base64 32 \| tr '+/' '-_' \| tr -d '=\n'`). Seals display names at rest; back it up apart from the database |
| `AUTH_ENCRYPTION_KEY_PREVIOUS` | No | none | Previous server encryption key during rotation. Follow [Replace the RSAuth Encryption Key](./deployment-container.md#replace-the-rsauth-encryption-key). |
| `AUTH_SETUP_TOKEN` | No | random, logged once | Token for the first registration, which creates the first administrator. Set it when several instances run, and for `server admin <username>`, which registers the first administrator with it |
| `AUTH_REGISTRATION` | No | `off` | `off`, `pending` (an administrator approves each sign-up), or `open` |
| `AUTH_TRUSTED_PROXIES` | No | none | IPs or CIDRs of the reverse proxy, so per-IP sign-in limits see the real client address |
| `AUTH_METHODS` | No | `password` | Keep `password` and optionally add `email`, `passkey`, or both |

### Two-Factor Sign-In

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `AUTH_MFA` | No | `false` | Enable authenticator enrollment, second-step verification and recovery codes |
| `AUTH_MFA_KEY` | With MFA | none | Separate 32-byte random key as unpadded base64url. Back it up outside the database |
| `AUTH_MFA_KEY_PREVIOUS` | No | none | Previous MFA key while retained factors are still sealed under it |
| `AUTH_MFA_ISSUER` | No | `RSAuth` | Name shown in authenticator apps |
| `AUTH_MFA_REQUIRED_ROLES` | No | none | Comma-separated roles that must enroll an authenticator at sign-in, such as `administrator` |
| `AUTH_MFA_ADMIN_RESET` | No | `false` | Enables the separately authorized RSAuth administrator reset route |
| `AUTH_MFA_WEBAUTHN` | No | `false` | Enable security keys as second factors. Also required when `AUTH_METHODS` includes `passkey` |
| `AUTH_WEBAUTHN_RP_ID` | With WebAuthn | none | Stable relying-party domain. Changing it makes existing keys unusable |
| `AUTH_WEBAUTHN_ORIGINS` | With WebAuthn | none | Comma-separated exact HTTPS origins. Include `AUTH_PUBLIC_URL`. Local HTTP is available on localhost |
| `AUTH_WEBAUTHN_RP_NAME` | No | MFA issuer | The name shown in the browser's security-key prompt |
| `AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE` | No | `true` | With `AUTH_ACCESS_TOKENS=true`, set to `false` to require an explicit choice when a factor changes. Otherwise leave unset |

### Account Mail

Enable these settings together. A person with a confirmed address can sign in with a mailed code or link and can recover a forgotten password. Account mail uses `AUTH_SMTP_*`. Device alerts have separate `ALERTS_SMTP_*` settings.

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `AUTH_EMAIL_LINK_URL` | With email | none | `AUTH_PUBLIC_URL` plus `/sign-in/email`. Use HTTPS, or HTTP on loopback for local testing. RSAuth adds a token fragment |
| `AUTH_PASSWORD_RECOVERY_URL` | With email | none | `AUTH_PUBLIC_URL` plus `/recover-password`, with the same scheme rules |
| `AUTH_EMAIL_SECRET` | With email | none | A random secret of at least 32 bytes. Generate it with `openssl rand -base64 32` and keep it outside the database |
| `AUTH_EMAIL_SECRET_PREVIOUS` | No | none | Previous email secret during rotation. Keep it through the lifetime of pending challenges, or for 90 days to keep known devices |
| `AUTH_EMAIL_NEW_ACCOUNTS` | No | `off` | Leave this `off`. Account mail is for existing accounts |
| `AUTH_EMAIL_CAPTCHA` | No | `true` | Require the bundled ALTCHA check when requesting sign-in or recovery mail |
| `AUTH_EMAIL_TTL_MINUTES` | No | `15` | Lifetime of a sign-in or recovery code and its link |
| `AUTH_EMAIL_PER_HOUR` | No | `5` | Mail allowance per address for unknown devices and a separate allowance for each known device |
| `AUTH_EMAIL_IP_PER_HOUR` | No | `30` | Mail requests per client IP per hour on each hub instance |
| `AUTH_SMTP_URL` | With email | none | `smtps://user:password@host:465` or `smtp://user:password@host:587?tls=required`. Percent-encode reserved characters in credentials |
| `AUTH_SMTP_FROM` | With SMTP | none | Sender address or display name and address, for example `Headquarter <accounts@example.com>` |
| `AUTH_SMTP_REPLY_TO` | No | none | Reply address |
| `AUTH_SMTP_CHECK` | No | `false` | Check the SMTP connection at startup |
| `AUTH_SMTP_TIMEOUT_SECONDS` | No | `10` | Timeout for delivery or the startup check, from 1 to 120 seconds |
| `AUTH_SMTP_ALLOW_PLAIN` | No | `false` | Allow cleartext SMTP for a mail catcher in `ENVIRONMENT=local` |
| `AUTH_SMTP_LOG` | No | `false` | A local logging substitute for SMTP that does not deliver messages or expose codes or links |

### Access Levels

Every Headquarter route belongs to one of four levels ([ADR-010](./adr/010-consent-and-permission-model.md)); each includes the ones below it:

| Level | Who | Without it |
| --- | --- | --- |
| Guest | Anyone, signed out | Never refused |
| User | RSAuth role `user` or higher | `401` without a session |
| Manager | RSAuth role `manager` or higher | `401` without a session, `403` below the role |
| Administrator | RSAuth role `administrator` | `401` without a session, `403` below the role |

Always public: `/`, `/health`, `/health/ready`, `/doc`, `/ui`, and RSAuth's own sign-in routes under `/api/auth`. Account administration (`/api/admin/users`) is for administrators.

| Routes | Level |
| --- | --- |
| `GET /api/v1/devices`, `GET /api/v1/devices/{deviceId}` | User: their own devices. Managers and administrators see every device; managers get `details: null` on other people's devices |
| `GET /api/v1/devices/{deviceId}/telemetry`, `GET /api/v1/devices/{deviceId}/telemetry/{fieldId}`, `GET /api/v1/devices/{deviceId}/sharing` | User: the device's owner and administrators (shared values only, "Hidden by owner" for the rest); managers get `403` on other people's devices |
| `PATCH /api/v1/devices/{deviceId}/sharing` | User: the device's owner only, administrators included (ADR-010) |
| `GET /api/v1/devices/{deviceId}/logs` | User: the device's owner and administrators, lines of sources the owner shares now; managers get `403` on other people's devices |
| `POST /api/v1/devices/{deviceId}/log-paths` | Administrator (the path starts shared only on the administrator's own device) |
| `DELETE /api/v1/devices/{deviceId}/log-paths` | User: the device's owner and administrators |
| `GET /api/v1/alerts`, `POST /api/v1/alerts/{alertId}/acknowledge` | User: alerts of their own devices; administrators, every alert |
| `/api/v1/alert-rules`, `/api/v1/alert-silences`, `/api/v1/alert-channels/test` | Administrator |
| `/api/v1/enrollment-tokens`, and every other `/api/v1/devices` route (approve, reject, revoke, rename, assign an owner, delete) | Administrator |
