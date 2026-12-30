#!/usr/bin/env bash
# Creates `apps/api/.env.local` from `apps/api/.env.sample` with new RSAuth secrets
# (`make setup`, CI). Leaves an existing file alone: never rotate an installation's keys.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

file=apps/api/.env.local
if [[ -f "$file" ]] && grep -qE '^[[:space:]]*(export[[:space:]]+)?AUTH_OPAQUE_SETUP(_PREVIOUS)?[[:space:]]*=' "$file"; then
  echo "Rename AUTH_OPAQUE_SETUP and AUTH_OPAQUE_SETUP_PREVIOUS to AUTH_OPAQUE_KEY and AUTH_OPAQUE_KEY_PREVIOUS in $file, preserving their values." >&2
  exit 1
fi
[[ ! -e "$file" ]] || exit 0

setup=$(cargo run --locked -q -p headquarter-api --bin server -- opaque-setup)
[[ -n "$setup" ]]
key=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
token=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')

tmp=$(mktemp apps/api/.env.XXXXXXXX.local)
trap 'rm -f "$tmp"' EXIT
{
  grep -vE '^AUTH_(OPAQUE_KEY|ENCRYPTION_KEY|SETUP_TOKEN)=' apps/api/.env.sample
  printf 'AUTH_OPAQUE_KEY=%s\nAUTH_ENCRYPTION_KEY=%s\nAUTH_SETUP_TOKEN=%s\n' "$setup" "$key" "$token"
} >"$tmp"
mv "$tmp" "$file"
