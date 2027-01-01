#!/usr/bin/env bash
# Runs an agent release binary (under qemu-user for other architectures) through an enrollment
# against a stand-in hub (#29, ADR-007): key generation, the pinned TLS handshake and an HTTP
# exchange must work on the target. The stand-in answers 418, so a working agent fails with
# `agent.hub.status 418`; with a wrong pin in the token it must report `agent.hub.pin-mismatch`.
# The 64-bit Linux releases must also accept the opt-in Palladium socket settings.
#
#   scripts/agent-smoke.sh <target> <binary>
#
# Needs openssl, python3 and, for other architectures, qemu-user.
set -euo pipefail

target=${1-}
binary=$(realpath "${2-}")
case "$target" in
  x86_64-*) machine= ;;
  aarch64-*) machine=aarch64 ;;
  armv7-*) machine=arm ;;
  mipsel-*) machine=mipsel ;;
  mips-*) machine=mips ;;
  *)
    echo "Usage: $0 <target> <binary>" >&2
    exit 2
    ;;
esac
[[ "$(uname -m)" == x86_64 ]] || {
  echo "Run the smoke test on an x86_64 host" >&2
  exit 2
}
emulator=()
if [[ -n "$machine" ]]; then
  # Debian and Ubuntu name it qemu-<machine> (package qemu-user) or qemu-<machine>-static.
  for name in "qemu-$machine" "qemu-$machine-static"; do
    if command -v "$name" >/dev/null; then
      emulator=("$name")
      break
    fi
  done
  if [[ ${#emulator[@]} -eq 0 ]]; then
    echo "No qemu-$machine; install qemu-user" >&2
    exit 2
  fi
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work=$(mktemp -d)
hub=
cleanup() {
  [[ -z "$hub" ]] || kill "$hub" 2>/dev/null || true
  rm -rf -- "$work"
}
trap cleanup EXIT
cd "$work"

encode() { basenc --base64url | tr -d '=\n'; }
openssl genpkey -algorithm ed25519 -out hub.key 2>/dev/null
openssl req -new -x509 -key hub.key -out hub.crt -subj /CN=hub -days 1 2>/dev/null
pin=$(openssl pkey -in hub.key -pubout -outform DER | openssl dgst -sha256 -binary | encode)
wrong=$(head -c 32 /dev/urandom | encode)
id=$(head -c 9 /dev/urandom | encode)
secret=$(head -c 16 /dev/urandom | encode)

port=$((20000 + RANDOM % 20000))
python3 -I "$ROOT/scripts/agent-smoke-hub.py" "$port" hub.crt hub.key 2>hub.log &
hub=$!
for _ in $(seq 50); do
  (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
  sleep 0.1
done

palladium_config=
if [[ "$target" == x86_64-unknown-linux-musl || "$target" == aarch64-unknown-linux-musl ]]; then
  palladium_config=',"palladium_socket":"/run/palladium/status.sock"'
  palladium_config+=',"palladium_policy_socket":"/run/palladium/policy.sock"'
  palladium_config+=',"palladium_policy_preview_socket":"/run/palladium/preview.sock"'
  palladium_config+=',"palladium_activity_socket":"/run/palladium/activity.sock"'
fi

enroll() {
  rm -rf state
  printf '{"hub":"127.0.0.1:%s","state":"%s/state"%s}\n' "$port" "$work" "$palladium_config" > config.json
  printf 'hq1.%s.%s.%s\n' "$id" "$secret" "$1" > token
  timeout 120 "${emulator[@]}" "$binary" --config config.json enroll --token-file token 2>&1 || true
}

"${emulator[@]}" "$binary" --version
output=$(enroll "$pin")
if [[ "$output" != *"agent.hub.status 418"* ]]; then
  printf 'Enrollment against the stand-in hub did not reach it over TLS:\n%s\n%s\n' "$output" "$(cat hub.log)" >&2
  exit 1
fi
output=$(enroll "$wrong")
if [[ "$output" != *"agent.hub.pin-mismatch"* || "$output" == *"agent.hub.status"* ]]; then
  printf 'The agent did not refuse a hub whose key does not match the pin:\n%s\n' "$output" >&2
  exit 1
fi
echo "$target: enrollment reached the stand-in hub over TLS and a wrong pin was refused"
