#!/usr/bin/env bash
# Creates `apps/api/.env.local` from `apps/api/.env.sample` with new RSAuth secrets
# (`make setup`, CI). Leaves an existing file alone: never rotate an installation's keys.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

file=apps/api/.env.local
[[ ! -e "$file" ]] || exit 0

setup=$(cargo run --locked -q -p headquarter-api --bin server -- opaque-setup)
[[ -n "$setup" ]]
key=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
token=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')

tmp=$(mktemp apps/api/.env.XXXXXXXX.local)
trap 'rm -f "$tmp"' EXIT
{
  grep -vE '^AUTH_(OPAQUE_SETUP|ENCRYPTION_KEY|SETUP_TOKEN)=' apps/api/.env.sample
  printf 'AUTH_OPAQUE_SETUP=%s\nAUTH_ENCRYPTION_KEY=%s\nAUTH_SETUP_TOKEN=%s\n' "$setup" "$key" "$token"
} >"$tmp"
mv "$tmp" "$file"
