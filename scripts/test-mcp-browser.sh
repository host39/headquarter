#!/usr/bin/env bash
# Signs in on the hosted MCP server with a real browser and calls a tool (scripts/mcp-browser.mjs).
# Runs the API with `apps/api/.env.local` on a database of its own, registers its first account,
# and starts `headquarter-mcp http` in front of it. Needs PostgreSQL, `psql` and Google Chrome
# (CHROME_BIN names another Chromium). MCP_BROWSER_BIN_DIR holds built `server` and
# `headquarter-mcp` programs; without it they are built.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -z "${MCP_BROWSER_ENV-}" ]]; then
  MCP_BROWSER_ENV=1 exec bash scripts/with-env.sh apps/api/.env.local bash "$0" "$@"
fi

bin=${MCP_BROWSER_BIN_DIR-}
if [[ -z "$bin" ]]; then
  cargo build -q -p headquarter-api -p headquarter-mcp --bins
  bin="${CARGO_TARGET_DIR:-target}/debug"
fi

work=$(mktemp -d)
pids=()
database="headquarter_mcp_browser_$$"
sql() {
  PGPASSWORD="$DB_PASSWORD" psql -q -v ON_ERROR_STOP=1 -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" \
    -d postgres -c "$1"
}
cleanup() {
  for pid in "${pids[@]}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  sql "DROP DATABASE IF EXISTS $database WITH (FORCE)" || true
  rm -rf -- "$work"
}
trap cleanup EXIT

wait_for() {
  for _ in $(seq 1 100); do
    curl -sf "$1" >/dev/null && return 0
    sleep 0.2
  done
  echo "scripts.test-mcp-browser.not-ready $1" >&2
  tail -n 20 "$work"/*.log >&2 || true
  return 1
}

api=http://localhost:3200
mcp=http://localhost:3201
sql "CREATE DATABASE $database"
export AUTH_PUBLIC_URL="$api" AUTH_READ_CREDENTIALS=true AUTH_ACCESS_TOKENS=false
export DB_NAME="$database" PORT=3200 DEVICE_PORT=3643 DEVICE_KEY_FILE="$work/device-key.der"

export MCP_BROWSER_PASSWORD="mcp-browser-$RANDOM$RANDOM$RANDOM"
"$bin/server" migrate >"$work/migrate.log" 2>&1
session=$("$bin/server" admin mcp_browser <<<"$MCP_BROWSER_PASSWORD")

# Rotate the key while this test database is private, then serve it with only the new key.
export AUTH_ENCRYPTION_KEY_PREVIOUS="$AUTH_ENCRYPTION_KEY"
AUTH_ENCRYPTION_KEY=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
"$bin/server" reseal
unset AUTH_ENCRYPTION_KEY_PREVIOUS

"$bin/server" >"$work/api.log" 2>&1 &
pids+=($!)
wait_for "$api/health"
printf 'Authorization: Bearer %s\n' "$session" |
  curl -fsS -H @- "$api/api/auth/me" |
  jq -e '.data.displayName == "mcp_browser"' >/dev/null
"$bin/headquarter-mcp" http --server "$api" --url "$mcp" --listen 127.0.0.1:3201 --allow-http \
  >"$work/mcp.log" 2>&1 &
pids+=($!)
wait_for "$mcp/.well-known/oauth-authorization-server"

node scripts/mcp-browser.mjs "$mcp" mcp_browser
