#!/usr/bin/env bash
# Creates `deploy/.env` from `env.sample` (mode 0600) and `deploy/apps/apps.yaml` from
# `apps.sample.yaml`, and fills every empty secret: the database
# and log store passwords, the RSAuth keys and the setup token of the first administrator. Builds the image first,
# since `server opaque-setup` generates AUTH_OPAQUE_KEY. Running it again changes nothing that
# is set: never rotate an installation's keys this way.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")"

[[ -e .env ]] || cp env.sample .env
if [[ -f ".env" ]] && grep -qE '^[[:space:]]*(export[[:space:]]+)?AUTH_OPAQUE_SETUP(_PREVIOUS)?[[:space:]]*=' ".env"; then
  echo "Rename AUTH_OPAQUE_SETUP and AUTH_OPAQUE_SETUP_PREVIOUS to AUTH_OPAQUE_KEY and AUTH_OPAQUE_KEY_PREVIOUS in .env, preserving their values." >&2
  exit 1
fi
if grep -qE '^([[:space:]]+|[[:space:]]*export[[:space:]]+)AUTH_OPAQUE_KEY[[:space:]]*=|^AUTH_OPAQUE_KEY[[:space:]]+=' .env; then
  echo "Write AUTH_OPAQUE_KEY=value in deploy/.env without export or spaces around the name. Preserve the existing value." >&2
  exit 1
fi
chmod 600 .env
# The apps file (docs/apps.md): readable by the server's user in the container, never replaced.
mkdir -p apps
chmod 755 apps
[[ -e apps/apps.yaml ]] || install -m 0644 apps.sample.yaml apps/apps.yaml

random() {
  head -c 32 /dev/urandom | base64 | tr -d "\n=" | tr "+/" "-_"
}

# Sets NAME=value when NAME is missing or empty; secrets never reach the terminal.
fill() {
  if grep -qE "^$1=." .env; then
    return
  fi
  local tmp
  tmp=$(mktemp .env.XXXXXXXX)
  grep -vE "^$1=" .env >"$tmp" || true
  printf '%s=%s\n' "$1" "$2" >>"$tmp"
  mv "$tmp" .env
}

fill DB_PASSWORD "$(random)"
fill AUTH_ENCRYPTION_KEY "$(random)"
fill AUTH_SETUP_TOKEN "$(random)"
fill VICTORIALOGS_PASSWORD "$(random)"
if ! grep -qE '^AUTH_OPAQUE_KEY=.' .env; then
  docker compose build api
  setup=$(docker run --rm --log-driver=none headquarter-api opaque-setup)
  [[ -n "$setup" ]]
  fill AUTH_OPAQUE_KEY "$setup"
fi
echo "deploy/.env is ready. Set DEVICE_ADDRESS and AUTH_PUBLIC_URL in it, then run: docker compose up -d"
