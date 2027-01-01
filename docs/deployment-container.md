# Container Deployment

The hub is two containers: the [API image](../apps/api/Dockerfile) and PostgreSQL, started by [deploy/compose.yaml](../deploy/compose.yaml). That is the whole minimal hub: device state, metric history and charts live in PostgreSQL, so it runs on old or low-power machines ([ADR-011](./adr/011-metric-and-log-storage.md)). Device logs need a third container, VictoriaLogs, which a hub without room for it leaves out (see [Device Logs](#device-logs)).

The API image runs a static Rust server as UID and GID `10001` in a `scratch` image that holds only `/server`, the built web app (`/web`) and a CA bundle. The same binary applies migrations (`server migrate`), cleans up after a restored backup (`server restored`), generates `AUTH_OPAQUE_KEY` (`server opaque-setup`), imports agent releases (`server release <dir>`) and runs the operator's account commands (`server admin`, `server session`). A reverse proxy on the host terminates HTTPS for the administration API; agents connect to the hub's own TLS listener.

## Requirements

- Docker Engine with the Compose plugin, `git`, `curl` and `jq` on the hub machine.
- A checkout of this repository on the hub. The image builds from source; review the embedded SQL in `packages/database/migrations/` first.

On a small board the build takes long. Build on another machine and copy the image over instead:

```bash
docker buildx build --platform linux/arm64 -f apps/api/Dockerfile -t headquarter-api --load .
docker save headquarter-api | ssh hub docker load
```

## First Run

From the checkout on the hub, create the environment file. `setup.sh` copies [deploy/env.sample](../deploy/env.sample) to `deploy/.env` (mode `0600`), builds the image and fills every empty secret: the database password, `AUTH_OPAQUE_KEY`, `AUTH_ENCRYPTION_KEY`, `AUTH_SETUP_TOKEN` and the log store's password. Running it again keeps every value that is set.

For existing installations, rename `AUTH_OPAQUE_SETUP` and `AUTH_OPAQUE_SETUP_PREVIOUS` to `AUTH_OPAQUE_KEY` and `AUTH_OPAQUE_KEY_PREVIOUS` before running setup or starting the new hub. Keep the existing secret values. This RSAuth revision changes the baseline schema and cannot migrate a database initialized with the earlier baseline. The upgrade was verified on a fresh test database. Preserve existing database and secret backups before planning an upgrade of a persistent installation.

```bash
cd deploy
./setup.sh
```

Set `DEVICE_ADDRESS` in `deploy/.env` to the VPN or LAN address of the hub that your devices reach. The default, `127.0.0.1`, serves only an agent on the hub itself. Set `AUTH_PUBLIC_URL` to the `https://` address people open the hub at ([reverse proxy](#reverse-proxy)); the default, `http://localhost:3000`, serves a browser on the hub or behind a tunnel. The other [variables](./env.md) are optional. Then start the hub and wait until it is ready:

```bash
docker compose up -d
curl --fail --retry 10 --retry-all-errors --retry-delay 2 http://127.0.0.1:3000/health/ready
```

Startup applies the migrations, then creates the device listener key in the `data` volume. `docker compose ps` marks a server that stops answering `unhealthy`; Docker does not restart it by itself.

### First Administrator

Open the hub in a browser and create the first administrator with `AUTH_SETUP_TOKEN` from `.env`. The compose file publishes it on `127.0.0.1` only, so set up the [reverse proxy](#reverse-proxy) first, or use a tunnel such as `ssh -L 3000:127.0.0.1:3000 hub` and open <http://localhost:3000>. Signing in works only at the address in `AUTH_PUBLIC_URL`. Devices are enrolled and approved under Devices.

The API calls on this page need a session token, which the server binary prints. `admin` registers the first administrator with `AUTH_SETUP_TOKEN` from `.env`, and `session` signs an existing account in. Both read the password from standard input. New passwords need at least 15 characters by default. `AUTH_PASSWORD_MIN_LENGTH` sets the minimum.

```bash
read -rsp 'Password: ' password; echo
TOKEN=$(printf '%s\n' "$password" | docker compose run --rm --no-deps -T api admin admin)
unset password
```

Later, swap `admin admin` for `session <username>` to get a new token. Every API call below sends it as `Authorization: Bearer $TOKEN`, read by `curl` from standard input (`-H @-`): an argument of a command shows in the list of processes, which every account on the machine can read. `printf` is part of the shell, so it starts no process of its own.

### Email Sign-In and Password Recovery

To enable account mail, set `AUTH_METHODS=password,email` in `deploy/.env` and fill the [account mail settings](./env.md#account-mail). Generate a separate `AUTH_EMAIL_SECRET` with `openssl rand -base64 32`, configure SMTP with TLS or required STARTTLS, and set `AUTH_EMAIL_LINK_URL` and `AUTH_PASSWORD_RECOVERY_URL` under the hub's public HTTPS origin. Keep `AUTH_EMAIL_NEW_ACCOUNTS=off`. Set `AUTH_SMTP_CHECK=true` to catch SMTP configuration errors at startup, then recreate the API container with `docker compose up -d api`.

People confirm a sign-in address in Settings under Account. The portal uses the bundled ALTCHA check for sign-in and recovery mail requests by default. The check talks only to the hub. A mailed link opens a confirmation page, where the person chooses whether to proceed.

To enable two-factor sign-in, set `AUTH_MFA=true` and generate a separate `AUTH_MFA_KEY` using the command for `AUTH_ENCRYPTION_KEY`. When replacing it, keep the old key in `AUTH_MFA_KEY_PREVIOUS` until existing factors are resealed or re-enrolled. Accounts in `AUTH_MFA_REQUIRED_ROLES` set up an authenticator in the portal at sign-in. People can save single-use sign-in recovery codes in Account Settings. The `headquarter-mcp login` command prompts for an authenticator or recovery code on an enrolled account. Complete first enrollment in the portal.

To enable security keys, also set `AUTH_MFA_WEBAUTHN=true`, choose a stable `AUTH_WEBAUTHN_RP_ID`, and include the hub's public HTTPS origin in `AUTH_WEBAUTHN_ORIGINS`. Add `passkey` to `AUTH_METHODS` alongside `password` to allow passkey sign-in. Account Settings distinguishes sign-in passkeys from keys used for the second step. Keep an authenticator or recovery codes available before removing a lost key. Password recovery can revoke registered sign-in passkeys. Register replacements after signing in again.

In **Account**, add an email address and confirm it with the mailed code. Confirmed addresses can use a mailed code or link to sign in and can recover a forgotten password. Recovery keeps the account's existing second factor. Account mail and alert email use separate SMTP settings. See the [RSAuth recovery contract](https://github.com/atb00ker/rsauth/blob/bd085d1ff673b58ba9f3a2cf2bb0fbb36a11c89f/docs/account-recovery.md).

### The Hub's Own Agent

The hub machine runs an agent too ([multi-node architecture](./multi-node-architecture.md)), managed like every other device. Create an enrollment token for it. Approval can be off here, since you install the agent yourself right away:

```bash
mkdir -p -m 700 ~/headquarter-private
printf 'Authorization: Bearer %s\n' "$TOKEN" |
  curl --fail -sS -H @- -H 'Content-Type: application/json' \
    -d '{"name":"Hub","platform":"linux","requireApproval":false}' \
    http://127.0.0.1:3000/api/v1/enrollment-tokens |
  (umask 077 && jq -r .data.token > ~/headquarter-private/token)
```

Install the agent from the `.deb` or tarball of the latest [release](https://github.com/host39/headquarter/releases) for the hub's architecture ([Linux packages](../apps/agent/README.md#linux-packages)). Until the first signed release is published, build the packages from this checkout with `scripts/agent-build.sh` and `scripts/agent-release.sh` ([release builds](../apps/agent/README.md#release-builds)). Point the agent at the device listener, enroll it and start it:

```bash
sudo apt install ./headquarter-agent_<version>_amd64.deb
echo '{ "hub": "127.0.0.1:3443" }' | sudo install -m 0640 -g headquarter-agent /dev/stdin /etc/headquarter-agent/config.json
sudo -u headquarter-agent headquarter-agent enroll < ~/headquarter-private/token && rm ~/headquarter-private/token
sudo systemctl enable --now headquarter-agent
```

Use `DEVICE_ADDRESS` instead of `127.0.0.1` in `hub` if you changed it. The device now shows as `active`, with the agent's hostname and version:

```bash
printf 'Authorization: Bearer %s\n' "$TOKEN" |
  curl --fail -sS -H @- http://127.0.0.1:3000/api/v1/devices | jq '.items[] | {name, state, details}'
```

For other devices, leave `requireApproval` out (it is on by default). After `enroll`, compare the fingerprint it printed with the device's `details.fingerprint` and approve it with `POST /api/v1/devices/{deviceId}/approve`.

## Apps

`setup.sh` also creates `deploy/apps/apps.yaml` from [deploy/apps.sample.yaml](../deploy/apps.sample.yaml). The server reads it as `/etc/headquarter/apps.yaml` (read only) and reloads it within 5 seconds of an edit; icon files can sit next to it and be named as `/etc/headquarter/<file>`. The format, who sees what and the health checks are in [apps.md](./apps.md). Check what the hub loaded, and any error with its line:

```bash
printf 'Authorization: Bearer %s\n' "$TOKEN" |
  curl --fail -sS -H @- http://127.0.0.1:3000/api/v1/app-configuration | jq '.data | {loadedAt, error, counts}'
```

## Device Logs

Logs are off until the hub has a log store. To turn them on, uncomment `VICTORIALOGS_URL=http://victorialogs:9428` (and, if wanted, `LOGS_RETENTION_DAYS` and `LOGS_MAX_MB`) in `deploy/.env`, then start the `logs` profile:

```bash
docker compose --profile logs up -d
```

VictoriaLogs keeps its data in the `logs` volume. It shares a network with the server alone, publishes no port and asks for `VICTORIALOGS_PASSWORD`, which `setup.sh` made: programs on the hub machine can reach a container's address, so the password is what keeps them out. Accounts that may use Docker can read the password, and they control the hub anyway. Plan for `LOGS_STORE_MAX_MB` of disk (2 GiB by default) and about a fifth of the machine's memory at most (`-memory.allowedPercent=20`). Agents then offer their log sources, which stay off until each device's owner shares them. Without the profile, leave `VICTORIALOGS_URL` unset: a URL nothing answers fails each log request and storage job.

## Reverse Proxy

Terminate HTTPS for the web app and the administration API at a proxy on the hub and forward to `http://127.0.0.1:3000`, the only address the compose file publishes it on. With Caddy, for example:

```text
hq.example.lan {
  tls internal
  reverse_proxy 127.0.0.1:3000
}
```

Drop `tls internal` for a public name that Caddy can get a certificate for. Keep the API off the public network. Set `AUTH_PUBLIC_URL=https://hq.example.lan` in `.env`, the address people open.

RSAuth limits sign-in attempts per client address. Docker forwards the loopback port through its proxy, so the server sees every request from the host as coming from the `hub` network's gateway. Set that address as `AUTH_TRUSTED_PROXIES` in `.env` so the limits use the address the proxy forwards:

```bash
docker network inspect headquarter_hub -f '{{(index .IPAM.Config 0).Gateway}}'
```

For a proxy in Docker instead, attach it to the `headquarter_hub` network, forward to `http://api:3000`, set `AUTH_TRUSTED_PROXIES` to the proxy container's address, and remove the `127.0.0.1:3000` port from the compose file.

## Device Listener

Agents connect to port `3443` (`DEVICE_PORT`) with mutual TLS ([ADR-009](./adr/009-device-enrollment-identity-and-trust.md)). The hub terminates this TLS itself: an agent trusts the hub only by the pin of the device listener key, and the hub knows each device by its client certificate. An HTTPS reverse proxy cannot sit in front of it. The compose file publishes it on `DEVICE_ADDRESS`; to put a proxy in front anyway, forward raw TCP (nginx `stream`, HAProxy `mode tcp`, a Traefik TCP router with TLS passthrough).

By default, the listener starts TLS directly and uses the TCP peer address for `DEVICE_NETWORKS` (private ranges by default), handshake and enrollment limits, and the device record. A TCP proxy that changes the source address makes all devices share its address and limits.

To preserve device addresses through such a proxy, set `DEVICE_TRUSTED_PROXIES` in `.env` to the proxy addresses seen by the hub, for example `DEVICE_TRUSTED_PROXIES=192.0.2.10,2001:db8:1::10`. A CIDR is also accepted. Trust only addresses reserved for the proxy. The hub relies on those peers to report the actual device address. Keep `DEVICE_NETWORKS` set to the allowed device ranges.

Configure the proxy to send PROXY protocol v2 before passing through the original TLS stream (HAProxy `send-proxy-v2`). The listener requires a TCP4 or TCP6 preface without optional TLVs from every listed peer within the existing handshake deadline. It checks the reported device address before starting TLS. Other peers still connect directly. This setting is independent of `AUTH_TRUSTED_PROXIES` on the web listener.

The key lives at `/data/device-key.der` in the `data` volume (`DEVICE_KEY_FILE`). Every enrollment token carries its pin, so keep the volume across upgrades and back it up: losing the key means enrolling every device again.

To rotate the key, call `POST /api/v1/hub-key/rotation`. Agents fetch the next key's pin with their settings; `GET /api/v1/hub-key` lists the devices that have not yet. `POST /api/v1/hub-key/rotation/complete` switches the listener to the new key without a restart, and those devices must enroll again. After a key leak, start and complete at once. The rotation keeps the next key at `/data/device-key.der.next` until it completes.

## Upgrades

Back up first (see below), then rebuild and restart from `deploy/`:

```bash
git pull
docker compose build api
docker compose up -d
```

Startup applies pending [migrations](./adr/002-database-migrations-and-seed.md) under a PostgreSQL advisory lock before it listens (`AUTO_MIGRATE=true`). Startup never seeds data or changes roles. Agents update through the hub once you import a signed agent release with `server release` ([ADR-012](./adr/012-agent-packaging-signing-and-updates.md)).

To run the server with an account that cannot change the schema, apply each release's migrations with a separate account first and set `AUTO_MIGRATE=false`:

```bash
read -rsp 'Password of the schema owner: ' DB_PASSWORD; echo; export DB_PASSWORD
docker compose run --rm --no-deps -e DB_USER=<owner> -e DB_PASSWORD api migrate
unset DB_PASSWORD
```

`-e DB_PASSWORD` without a value passes the one of your shell, so it stays out of the history and of the list of processes.

Grant the runtime account `SELECT` on `_sqlx_migrations` and `auth._sqlx_migrations` alongside its application permissions. Without auto-migration, startup requires an exact match between the recorded migrations and the embedded versions and checksums, and stops before it listens on missing history, a mismatch or a database failure. `DB_READONLY_USER` and `DB_READONLY_PASSWORD` on the `migrate` command also manage the readonly role.

Before 1.0, RSAuth edits its one baseline migration in place. After an update that changes it, the server refuses to start ("Auth schema does not match this version of rsauth") and there is no upgrade path: recreate the database, create the first administrator again and enroll every device again. Locally, `pnpm db:reset` does the same.

```bash
docker compose stop api
docker compose exec -T postgres sh -c 'dropdb -U headquarter headquarter && createdb -U headquarter headquarter'
docker compose up -d
```

### Replace the RSAuth Encryption Key

This key seals account data at rest. The device listener uses a separate key.

1. Back up the database and keep its corresponding encryption key in the secret store. On every API instance, set `AUTH_ENCRYPTION_KEY_PREVIOUS` to the current key and set `AUTH_ENCRYPTION_KEY` to a new independent key in the same format. Recreate each API container with `docker compose up -d --force-recreate api` so every instance uses the new configuration before resealing.
2. Run `docker compose run --rm --no-deps api reseal` from `deploy/`. The command prints resealed, unreadable and remaining counts. It exits unsuccessfully while values still need attention. Retry if concurrent writes caused rows to be skipped, and investigate unreadable values before removing the old key.
3. When zero values remain, remove `AUTH_ENCRYPTION_KEY_PREVIOUS` from all instances and recreate the API containers again. Keep the old key in the secret store for as long as any database backup still requires it.

## Backups

A hub has three things to back up, each on its own: the database, the device listener key and `deploy/.env`. Keep the copies off the hub.

```bash
mkdir -p -m 700 ~/headquarter-private
(
  umask 077
  docker compose exec -T postgres pg_dump -U headquarter -Fc headquarter > ~/headquarter-private/headquarter-$(date +%F).dump
  docker compose cp api:/data/device-key.der ~/headquarter-private/device-key.der
  cp .env ~/headquarter-private/headquarter.env
)
chmod 600 ~/headquarter-private/*
```

The files hold every secret of the hub, so they stay in a folder only you can open, outside the checkout. The `umask` is for these commands alone: set for the whole shell, it would make files from a later `git pull` unreadable for the containers.

One dump covers device state, metric history and the audit log, so they restore together. Add `--exclude-table-data='telemetry_samples*'` to leave out the raw samples of the last 48 hours; the hourly history stays. During a key rotation, also copy `/data/device-key.der.next`. `.env` holds `AUTH_OPAQUE_KEY` and `AUTH_ENCRYPTION_KEY`: without them no password works and display names cannot be read.

Data the hub deletes, such as history a device owner stops sharing, stays in older backups until they age out, so keep backups for 30 days or less. The hub does not promise secure erasure (ADR-011). The `logs` volume is left out of backups: device logs are short-lived by design.

App pins that someone migrated to device-only encryption may still be readable in backups taken before migration. New database dumps hold the sealed preference and the RSAuth vault header. The user keeps the recovery key separately. Restoring a dump cannot recover lost device keys or recovery material.

To restore on a fresh machine, copy the three files to `~/headquarter-private` (mode `0700`), put `headquarter.env` back as `deploy/.env` with mode `0600`, restore the key into the volume before the first start, then the database:

```bash
docker compose create
docker run --rm -v headquarter_data:/data -v "$HOME/headquarter-private":/backup:ro busybox \
  sh -c 'cp /backup/device-key.der /data/ && chown 10001:10001 /data/device-key.der && chmod 600 /data/device-key.der'
docker compose up -d --wait postgres
docker compose exec -T postgres pg_restore -U headquarter -d headquarter --clean --if-exists < ~/headquarter-private/headquarter-<date>.dump
docker compose run --rm --no-deps -T api restored
DEVICE_ADDRESS=127.0.0.1 docker compose up -d
```

A dump brings back everything that was ended after it was made: a revoked device, a signed-out session, sharing that its owner switched off. Run `restored` before the server starts. It ends all sessions and access tokens, cancels waiting changes and unused enrollment tokens, removes invitation and password reset links (send new ones), has every agent fetch its settings anew, and lists the devices with the time of their last Activity entry. The last command keeps the device port on the hub itself while you go through that list: revoke what should not be there and ask owners to check what they share. Check accounts, roles and passwords changed since the dump too. Then run `docker compose up -d` to open the port on `DEVICE_ADDRESS` again.

## Low-Power Hardware

Idle on x86_64, the server used about 6 MiB of memory and PostgreSQL about 17 MiB (measured 2026-12-19 with the settings below; not yet measured on a Raspberry Pi). The server keeps at most 4 database connections. Leave the `logs` profile off on a small board; nothing else depends on it. On a board with 1 GB of memory, give PostgreSQL smaller buffers in a `deploy/compose.override.yaml`, which Compose reads next to the compose file:

```yaml
services:
  postgres:
    command: [postgres, -c, shared_buffers=32MB, -c, max_connections=20, -c, work_mem=2MB, -c, maintenance_work_mem=16MB, -c, effective_cache_size=128MB]
```

## Health Checks

Probe the server from the host or the proxy. The runtime image has no shell or HTTP client.

| Probe | Path |
| --- | --- |
| Liveness | `GET /health` |
| Readiness | `GET /health/ready` returns `503` if PostgreSQL becomes unreachable after startup |

On `SIGTERM` the server stops accepting connections, gives in-flight requests 8 seconds to finish, drops the rest and closes the pool. `docker stop` kills a container after 10 seconds, so raise its `--time` together with `Limits::shutdown` in `apps/api/src/helpers/serve.rs`.

## Checks

`scripts/deploy-check.sh <agent-binary>` follows this guide on the current machine, from `setup.sh` to the hub's own agent enrolled and reporting, as the compose project `headquarter-check`, and removes it afterwards. Pull requests that change the image or `deploy/` run it.
