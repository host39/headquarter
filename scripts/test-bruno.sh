#!/usr/bin/env bash
# Runs the Bruno collection against the API and its device listener. Starts the API with
# `apps/api/.env.local` when it is not already listening, and stops it afterwards. The device
# listener tests present a throwaway Ed25519 client certificate made here.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BASE_URL="${BASE_URL:-http://localhost:3000}"
RUN_DIR="apps/api/tests/bruno/.run"
mkdir -p "$RUN_DIR"

api_pid=""
cleanup() {
  if [[ -n "$api_pid" ]]; then
    kill "$api_pid" 2>/dev/null || true
    wait "$api_pid" 2>/dev/null || true
  fi
}
trap cleanup EXIT

if ! curl -sf "$BASE_URL/health" >/dev/null; then
  if [[ -z "${BRUNO_API_EXECUTABLE:-}" ]]; then
    cargo build -q -p headquarter-api --bin server
    BRUNO_API_EXECUTABLE="${CARGO_TARGET_DIR:-target}/debug/server"
  fi
  bash scripts/with-env.sh apps/api/.env.local "$BRUNO_API_EXECUTABLE" >"$RUN_DIR/api.log" 2>&1 &
  api_pid=$!

  for _ in $(seq 1 50); do
    curl -sf "$BASE_URL/health" >/dev/null && break
    sleep 0.2
  done

  if ! curl -sf "$BASE_URL/health" >/dev/null; then
    echo "scripts.test-bruno.api-not-ready $BASE_URL" >&2
    tail -n 20 "$RUN_DIR/api.log" >&2 || true
    exit 1
  fi
fi

# A client certificate whose key no device holds. The hub's certificate is self-signed (agents
# trust it by its pin), hence `--insecure`.
openssl req -x509 -newkey ed25519 -nodes -days 1 -subj /CN=bruno \
  -keyout "$RUN_DIR/agent.key" -out "$RUN_DIR/agent.crt" 2>/dev/null
cat >"$RUN_DIR/client-certs.json" <<JSON
{"enabled": true, "certs": [{"domain": "localhost:3443", "type": "cert",
  "certFilePath": "$ROOT/$RUN_DIR/agent.crt", "keyFilePath": "$ROOT/$RUN_DIR/agent.key"}]}
JSON

cd apps/api/tests/bruno
"$ROOT/node_modules/.bin/bru" run --env development --insecure \
  --client-cert-config "$ROOT/$RUN_DIR/client-certs.json"
