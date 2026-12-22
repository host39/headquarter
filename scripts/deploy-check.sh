#!/usr/bin/env bash
# Follows docs/deployment-container.md on this machine: `deploy/setup.sh` (twice, the second run
# must change nothing), `docker compose up`, the first administrator, an enrollment token, and the
# hub's own agent enrolled and reporting. Runs as the compose project `headquarter-check` and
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
  docker compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf -- "$work" .env
}
trap cleanup EXIT
api=http://127.0.0.1:3000

./setup.sh
before=$(sha256sum .env)
./setup.sh
[[ "$(sha256sum .env)" == "$before" ]] || { echo "a second setup.sh changed .env" >&2; exit 1; }
[[ "$(stat -c %a .env)" == 600 ]] || { echo ".env is not mode 0600" >&2; exit 1; }

docker compose up -d --wait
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

curl --fail -sS -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d '{"name":"Hub","platform":"linux","requireApproval":false}' \
  "$api/api/v1/enrollment-tokens" | jq -r .data.token >"$work/token"
printf '{ "hub": "127.0.0.1:3443", "state": "%s" }\n' "$work/state" >"$work/config.json"
"$agent" --config "$work/config.json" enroll <"$work/token"
timeout 10 "$agent" --config "$work/config.json" run || [[ $? == 124 ]]

devices=$(curl --fail -sS -H "Authorization: Bearer $token" "$api/api/v1/devices")
jq -e '.items | length == 1 and .[0].state == "active" and .[0].lastSeenAt != null
  and .[0].details.hostname != null' <<<"$devices" >/dev/null || {
  echo "the hub's agent is not active and reporting: $devices" >&2
  exit 1
}
echo "Deployment check passed: the hub's own agent is enrolled and reporting"
