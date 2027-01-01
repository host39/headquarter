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
| `DEVICE_KEY_FILE` | No | `data/device-key.der` (`/data/device-key.der` in the container) | The hub creates its device listener key (Ed25519, PKCS#8 DER) with mode `0600` on first start. Keep both this file and the `.next` key used during rotation accessible only to their owner (`0600` or `0400`). Enrollment tokens carry the key's pin ([ADR-009](./adr/009-device-enrollment-identity-and-trust.md)). Back up the keys separately from the database |
| `DEVICE_HOST` | No | `0.0.0.0` | Bind address of the device listener, which agents dial with mutual TLS, for example the VPN or LAN address ([device listener](./deployment-container.md#device-listener)) |
| `DEVICE_PORT` | No | `3443` | Port of the device listener; must differ from `PORT` |
| `DEVICE_NETWORKS` | No | loopback, private, shared (`100.64.0.0/10`), link-local and unique local ranges | Comma-separated CIDR ranges allowed as device sources before TLS. Applies to direct and proxied devices. `0.0.0.0/0,::/0` accepts every address |
| `DEVICE_TRUSTED_PROXIES` | No | none | Comma-separated IP addresses or CIDRs of raw TCP proxy peers required to send a [PROXY v2 preface](./deployment-container.md#device-listener) before TLS. Other peers connect directly |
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

## Palladium

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PALLADIUM_ENABLED` | No | `false` | Show the Palladium integration for authorized administrators on enrolled Linux devices |
| `PALLADIUM_URLS` | No | none | A JSON object mapping stable Headquarter device UUIDs to optional browser URLs |

Set these on the API. Use the device ID from the device page URL and include the independent
Palladium deployment's path. For example, configure one host as follows.

```dotenv
PALLADIUM_ENABLED=true
PALLADIUM_URLS='{"01900000-0000-7000-8000-000000000001":"https://firewall.example.com/palladium/"}'
```

For multiple hosts, replace the single-host map with one entry per device.

```dotenv
PALLADIUM_URLS='{"01900000-0000-7000-8000-000000000001":"https://firewall.example.com/palladium/","01900000-0000-7000-8000-000000000002":"https://second.example.com/firewall/"}'
```

Each link must be an absolute HTTP or HTTPS URL with a host and without credentials, a query,
or a fragment. A missing or invalid entry hides the optional link. Device firewall reads still
use the enrolled Agent when separately authorized and supported. Headquarter opens the configured
address only on click, and Palladium handles its own sign-in.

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

## Firewall Read Cache

The Hub caches live firewall reads in process memory by default. In Valkey mode, the
worker that owns the enrolled Agent connection can cache Status, redacted Policy, and a
complete first page of redacted Activity. The Hub checks the isolated cache service before
reading or writing and checks it again before returning confirmed data. Every reuse
also requires live Agent proof and the requester's current authorization.

Status and Policy misses request a full snapshot from the Agent. A missed Activity
repeat before dispatch leaves the current receipt available to continue or close the view.
An Activity repeat that fails verification after dispatch needs a fresh view. Reads that
include destinations bypass Valkey. A same-host forwarder can reuse the owner's cache
for Status, redacted Policy and redacted Activity through the private socket below.

The optional `firewall-cache` job at `/api/v1/jobs` reports the service check without the
connection URL or its credentials. A missing or invalid URL, connection failure, or unsafe
server configuration marks the job failed.

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `FIREWALL_CACHE_BACKEND` | No | `memory` | Set to `memory` or `valkey`. An unknown value is a configuration error |
| `FIREWALL_VALKEY_URL` | For Valkey caching | none | Use `redis://headquarter:<password>@host:6379/0` on a dedicated private network. The port and database `0` path are optional. Percent-encode reserved characters in the password |

The [Valkey Compose override](../deploy/firewall-cache.compose.yaml) runs the dedicated
service on an isolated network with the Hub.

Supply the following paths when using the override. Keep the files outside the repository
and any backup. Set file permissions so the Docker daemon can mount them and the service
user (UID/GID `10001:10001` inside the container) can read them.

| Compose variable | File contents |
| --- | --- |
| `FIREWALL_VALKEY_PASSWORD_FILE` | One high-entropy password on a single line |
| `FIREWALL_VALKEY_ACL_FILE` | Valkey ACL rules matching the password |

Generate a dedicated password, for example with `openssl rand -hex 32`. Substitute the
SHA-256 digest of the password bytes without the terminating newline in the ACL rule.
Keep the `#` before the digest.

```text
user default off resetpass resetkeys resetchannels -@all
user headquarter on #<password-sha256> ~hq:firewall:* resetchannels -@all +config|get +info +get +psetex +unlink +ping
```

From `deploy/`, add `FIREWALL_CACHE_BACKEND=valkey` and the connection URL to the API's
`.env` using the same password as the service. Keep the URL out of shared copies of the
environment file. Apply the override to start the service and attach the API to its network.

```sh
docker compose -f compose.yaml -f firewall-cache.compose.yaml up -d api firewall-cache
```

The service is reachable at `firewall-cache:6379` on the private cache network. Its mounted
configuration is read-only and its data directory is a tmpfs with no persistent volume.
Keep the instance dedicated, disable host swap for this workload where required, and keep
administrative commands outside the application's ACL. The admission check verifies current
persistence, replication, memory, and logging settings. It cannot certify the server's
history or prevent privileged host changes. Use `sh scripts/firewall-cache-smoke.sh` from
the repository root to exercise the profile with a disposable Valkey instance.

### Same-Host Firewall Read Workers

The default `standalone` role serves the portal and enrolled Agents in one process. On Linux,
the `owner` role adds a private Unix socket for Status, redacted Policy and redacted
Activity. It uses the same Hub authorization and enrolled Agent connection as the
owner's main listener. A `forwarder` serves only those read routes and health checks. It runs with the same database and RSAuth
configuration, a distinct HTTP bind address or port, and its own writable data directory.
Leave `DEVICE_KEY_FILE` unset for the worker's separate default, or set it to a path
distinct from the owner's key. The forwarder runs without an Agent listener, schema
migration, apps file loading or periodic upkeep jobs.

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `FIREWALL_WORKER_ROLE` | No | `standalone` | On Linux, set to `owner` or `forwarder` to enable same-host firewall reads |
| `FIREWALL_WORKER_SOCKET` | With owner or forwarder | none | Use the same absolute Unix socket pathname on both processes |

Run both processes under the same dedicated service UID. Place the socket in an existing
mode `0700` directory owned by that UID. All ancestors must be owned by root or the
service UID, without symlinks or group or world write access. Both peers authenticate
the other process using the kernel's Unix socket credentials. The owner removes its socket
on graceful shutdown. After an abrupt termination, remove a stale socket file only after
confirming the old listener is stopped.

The forwarder accepts Status, redacted Policy and redacted Activity POST requests under
`/api/v1/devices/{deviceId}/firewall/`. Status and Policy can use `?refresh=true`.
With `PALLADIUM_ENABLED=true` on both workers, redacted Policy accepts
`containerBindings=true` to verify a container for the current session. Activity
accepts its usual JSON body, including the selected container binding and one-use
receipts. The owner checks that an Activity receipt belongs to a redacted view
before dispatch to the Agent.

Keep destination-bearing requests, rule previews, device detail, Agent traffic, sign-out,
device changes, and all other
browser routes on the owner. If the proxy cannot distinguish Policy queries or Activity
projections and their continuations, route all requests for that operation to the owner.

The forwarder checks authorization before sending the request. The owner revalidates the
same session and applicable grant and releases data only after fresh enrolled Agent confirmation.
The forwarder discards a reply if its grant expires in transit. If the worker loses the
owner's reply while continuing an Activity view, the client receives `cursor_reset` and can
open a fresh view. The forwarder keeps no cache and does not retry.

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

People sign in through [RSAuth](https://github.com/atb00ker/rsauth) ([ADR-005](./adr/005-authentication-with-rsauth.md)). Devices use their own credentials ([ADR-009](./adr/009-device-enrollment-identity-and-trust.md)). Hubs use password sign-in by default and can enable account mail. The server never sees the password during web sign-in. These settings follow the [pinned RSAuth configuration](https://github.com/atb00ker/rsauth/blob/3f8c37d8d79d494f0d7d4c15c7aedaaa9554eb99/docs/integration.md#4-configure).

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
| `AUTH_READ_CREDENTIALS` | No | `false` | Enable server-enforced [read-only MCP credentials](mcp.md). Personal access token issuance can stay disabled |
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

The portal at `/`, `/health`, `/health/ready`, and RSAuth's sign-in routes under `/api/auth` are public. The [OpenAPI document and Swagger UI](./openapi.md) at `/doc` and `/ui` are available only with `ENVIRONMENT=local`. Account administration (`/api/admin/users`) is for administrators.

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
