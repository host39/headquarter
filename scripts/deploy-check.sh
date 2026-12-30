#!/usr/bin/env bash
# Follows docs/deployment-container.md on this machine: `deploy/setup.sh` (twice, the second run
# must change nothing), `docker compose up`, the first administrator, an enrollment token, and the
# hub's own agent enrolled and reporting; the log store with its password, which refuses everyone
# else; the backup, with the modes of its files; and a restore followed by `server restored`. Runs as the compose project `headquarter-check` and
# removes its containers and volumes afterwards. Needs Docker with Compose, curl, jq, and an agent
# binary for this machine.
#
#   scripts/deploy-check.sh <agent-binary>
set -euo pipefail

if [[ ! -x "${1-}" ]]; then
  echo "Usage: $0 <agent-binary>" >&2
  exit 2
fi
agent=$(realpath "$1")
cd "$(dirname "${BASH_SOURCE[0]}")/../deploy"
if [[ -e .env ]]; then
  echo "deploy/.env exists; this check creates its own and will not touch it" >&2
  exit 1
fi

export COMPOSE_PROJECT_NAME=headquarter-check
work=$(mktemp -d)
cleanup() {
  docker compose --profile logs down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf -- "$work" .env
}
trap cleanup EXIT
api=http://127.0.0.1:3000

./setup.sh
before=$(sha256sum .env)
./setup.sh
[[ "$(sha256sum .env)" == "$before" ]] || { echo "a second setup.sh changed .env" >&2; exit 1; }
[[ "$(stat -c %a .env)" == 600 ]] || { echo ".env is not mode 0600" >&2; exit 1; }

sed -i 's|^# \(VICTORIALOGS_URL=\)|\1|' .env
printf '\nAUTH_ACCESS_TOKENS=true\n' >> .env
docker compose --profile logs up -d --wait
curl --fail -sS --retry 15 --retry-all-errors --retry-delay 2 "$api/health/ready" >/dev/null
# To a file: `grep -q` on a pipe would close it early.
curl --fail -sS "$api/devices" >"$work/page"
grep -q '<div id="root">' "$work/page" || { echo "the image does not serve the web app" >&2; exit 1; }

password=$(head -c 24 /dev/urandom | base64)
token=$(printf '%s\n' "$password" | docker compose run --rm --no-deps -T api admin admin)
if printf '%s\n' "$password" | docker compose run --rm --no-deps -T api admin second 2>/dev/null; then
  echo "a second first administrator was registered" >&2
  exit 1
fi
token=$(printf '%s\n' "$password" | docker compose run --rm --no-deps -T api session admin)

# `curl` with the session on standard input, as the guide does.
signed() {
  printf 'Authorization: Bearer %s\n' "$token" | curl -sS -H @- "$@"
}
enrollment_token() {
  signed --fail -H 'Content-Type: application/json' \
    -d '{"name":"Hub","platform":"linux","requireApproval":false}' \
    "$api/api/v1/enrollment-tokens" | jq -r .data.token
}
enrollment_token >"$work/token"
printf '{ "hub": "127.0.0.1:3443", "state": "%s" }\n' "$work/state" >"$work/config.json"
"$agent" --config "$work/config.json" enroll <"$work/token"
timeout 10 "$agent" --config "$work/config.json" run || [[ $? == 124 ]]

devices=$(signed --fail "$api/api/v1/devices")
jq -e '.items | length == 1 and .[0].state == "active" and .[0].lastSeenAt != null
  and .[0].details.hostname != null' <<<"$devices" >/dev/null || {
  echo "the hub's agent is not active and reporting: $devices" >&2
  exit 1
}

# The guide's other checks: the apps file loaded, the gateway a reverse proxy is trusted by, and
# the health check.
signed --fail "$api/api/v1/app-configuration" | jq -e '.data.error == null' >/dev/null ||
  { echo "the hub did not load the apps file" >&2; exit 1; }
[[ -n "$(docker network inspect "${COMPOSE_PROJECT_NAME}_hub" -f '{{(index .IPAM.Config 0).Gateway}}')" ]] ||
  { echo "the hub network has no gateway to trust" >&2; exit 1; }
docker compose exec -T api /server health || { echo "the health check fails" >&2; exit 1; }

# The log store: only the server gets in. A program on this machine reaches the container's
# address, a container reaches it only on the `logs` network.
store=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' \
  "$(docker compose --profile logs ps -q victorialogs)")
[[ "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
  "http://$store:9428/select/logsql/query?query=*")" == 401 ]] ||
  { echo "the log store answers this machine without a password" >&2; exit 1; }
answer=$(docker run --rm --network headquarter-check_logs busybox \
  wget -q -O - 'http://victorialogs:9428/select/logsql/query?query=*' 2>&1) &&
  { echo "the log store answers another container without a password" >&2; exit 1; }
grep -q 401 <<<"$answer" || { echo "not refused: $answer" >&2; exit 1; }
if docker run --rm --network headquarter-check_hub busybox \
  wget -q -T 5 -O /dev/null http://victorialogs:9428/health 2>/dev/null; then
  echo "the log store is on the network of other containers" >&2
  exit 1
fi
# A restart runs the log jobs with the device enrolled: the size cap reads the store and the
# retention job deletes through it.
docker compose restart api
curl --fail -sS --retry 15 --retry-all-errors --retry-delay 2 "$api/health/ready" >/dev/null
device=$(jq -r '.items[0].id' <<<"$devices")
signed --fail "$api/api/v1/devices/$device/logs" >/dev/null
for _ in $(seq 30); do
  jobs=$(signed --fail "$api/api/v1/jobs")
  jq -e '[.data[] | select((.job == "log-size-cap" or .job == "log-retention")
    and .lastSucceededAt != null and .failures == 0)] | length == 2' <<<"$jobs" >/dev/null && break
  jobs=
  sleep 1
done
[[ -n "$jobs" ]] || { echo "the server cannot use the log store" >&2; exit 1; }

# The guide's backup: nothing for other accounts to read.
(
  export HOME=$work/home
  mkdir -p "$HOME"
  mkdir -p -m 700 ~/headquarter-private
  umask 077
  docker compose exec -T postgres pg_dump -U headquarter -Fc headquarter >~/headquarter-private/hub.dump
  docker compose cp api:/data/device-key.der ~/headquarter-private/device-key.der
  cp .env ~/headquarter-private/headquarter.env
  chmod 600 ~/headquarter-private/*
)
[[ "$(stat -c %a "$work/home/headquarter-private")" == 700 ]] ||
  { echo "the backup folder is open to others" >&2; exit 1; }
if [[ -n "$(find "$work/home/headquarter-private" -type f ! -perm 600)" ]]; then
  echo "a backup file is open to others" >&2
  exit 1
fi

# A restore: what the dump holds that was temporary is ended by `server restored`.
# Use a fresh sign-in to create a personal access token and an unused invitation.
token=$(printf '%s\n' "$password" | docker compose run --rm --no-deps -T api session admin)
signed --fail -H 'Content-Type: application/json' \
  -d '{"name":"Restore test","scopes":["read"],"expiresInDays":1}' \
  "$api/api/auth/tokens" | jq -e '.data.token | startswith("rsauth_pat_")' >/dev/null
signed --fail "$api/api/auth/tokens" | jq -e '.total == 1' >/dev/null
enrollment=$(signed --fail -H 'Content-Type: application/json' \
  -d '{"username":"restore_invitee","displayName":"Restore Invitee","role":"user"}' \
  "$api/api/admin/users/invite" | jq -er .data.enrollment)
enrollment_field() {
  local problem=$1
  # The server looks up the invitation first, then validates this malformed registration request.
  # The failing field distinguishes a usable invitation from one ended by restore.
  printf '{"enrollment":"%s","registrationRequest":"AA"}' "$enrollment" |
    curl -sS -H 'Content-Type: application/json' --data-binary @- "$api/api/auth/opaque/enroll/start" |
    jq -e --arg field "$problem" '.code == "VALIDATION_ERROR" and .field == $field' >/dev/null
}
enrollment_field registrationRequest
enrollment_token >/dev/null
docker compose exec -T postgres psql -q -v ON_ERROR_STOP=1 -U headquarter -d headquarter -c \
  "INSERT INTO commands (created_at, expires_at, id, device_id, requested_by, state, capability, arguments)
   SELECT now(), now() + interval '1 hour', gen_random_uuid(), id, gen_random_uuid(), 'queued', 'dns.servers', '{}'
   FROM devices"
docker compose exec -T postgres pg_dump -U headquarter -Fc headquarter >"$work/restore.dump"
docker compose stop api
# As on a fresh machine, into an empty database.
docker compose exec -T postgres sh -c 'dropdb -U headquarter headquarter && createdb -U headquarter headquarter'
docker compose exec -T postgres pg_restore -U headquarter -d headquarter --clean --if-exists <"$work/restore.dump"
# Restore must work even when the configured SMTP startup check cannot connect.
docker compose run --rm --no-deps -T \
  -e AUTH_METHODS=password,email \
  -e AUTH_PUBLIC_URL=https://restore.example.invalid \
  -e AUTH_EMAIL_LINK_URL=https://restore.example.invalid/sign-in/email \
  -e AUTH_PASSWORD_RECOVERY_URL=https://restore.example.invalid/recover-password \
  -e AUTH_EMAIL_SECRET="$(openssl rand -base64 32)" \
  -e 'AUTH_SMTP_URL=smtp://127.0.0.1:1?tls=required' \
  -e AUTH_SMTP_FROM=accounts@example.invalid \
  -e AUTH_SMTP_CHECK=true \
  api restored >"$work/restored"
grep -Eq 'Ended [1-9][0-9]* sessions and 1 access tokens, cancelled 1 waiting changes and 1 unused enrollment tokens, and removed 1 invitation' "$work/restored" || {
  echo "unexpected report: $(cat "$work/restored")" >&2
  exit 1
}
DEVICE_ADDRESS=127.0.0.1 docker compose up -d --wait
curl --fail -sS --retry 15 --retry-all-errors --retry-delay 2 "$api/health/ready" >/dev/null
[[ "$(signed -o /dev/null -w '%{http_code}' "$api/api/v1/devices")" == 401 ]] ||
  { echo "a session from the dump still works" >&2; exit 1; }
enrollment_field enrollment
token=$(printf '%s\n' "$password" | docker compose run --rm --no-deps -T api session admin)
signed --fail "$api/api/auth/tokens" | jq -e '.total == 0' >/dev/null
left=$(docker compose exec -T postgres psql -tA -U headquarter -d headquarter -c \
  "SELECT count(*) FROM commands WHERE state IN ('awaiting_owner', 'queued', 'sent')")
[[ "$left" == 0 ]] || { echo "a waiting change is left" >&2; exit 1; }
echo "Deployment check passed"
