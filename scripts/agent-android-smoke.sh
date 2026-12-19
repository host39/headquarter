#!/usr/bin/env bash
# Installs the agent APK on a running emulator and drives it through adb the way an owner enrolls
# a phone (ADR-013): the control provider answers only the adb shell, the library loads, the
# Keystore seal works, the collectors run, and enrollment reaches a stand-in hub on the host over
# pinned TLS (it answers 418, so a working agent fails with `agent.hub.status 418`; with a wrong
# pin rustls must refuse the hub's certificate, ApplicationVerificationFailure).
#
#   scripts/agent-android-smoke.sh <apk>
#
# Needs adb with one emulator attached, openssl and python3.
set -euo pipefail
[[ -z "${ANDROID_HOME-}" ]] || export PATH="$ANDROID_HOME/platform-tools:$PATH"

apk=$(realpath "${1-}")
[[ -f "$apk" ]] || {
  echo "Usage: $0 <apk>" >&2
  exit 2
}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work=$(mktemp -d)
hub=
cleanup() {
  [[ -z "$hub" ]] || kill "$hub" 2>/dev/null || true
  rm -rf -- "$work"
}
trap cleanup EXIT
cd "$work"

control() {
  local method=$1
  shift
  # adb shell hands one command line to the device's shell: single-quote each argument for it.
  local quoted=() arg
  for arg in "$@"; do quoted+=("'${arg//\'/\'\\\'\'}'"); done
  timeout 180 adb shell content call --uri content://com.host39.headquarter.control \
    --method "$method" "${quoted[@]}" 2>&1
}

fail() {
  printf '%s\n%s\n' "$1" "$2" >&2
  adb logcat -d -s Headquarter AndroidRuntime >&2 || true
  exit 1
}

timeout 300 adb install -r "$apk"

output=$(control status)
[[ "$output" == *'{"ok":{"enrolled":false}}'* ]] || fail "status before enrollment:" "$output"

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

# The emulator reaches the host's loopback at 10.0.2.2.
output=$(control enroll --arg "10.0.2.2:$port" --extra "token:s:hq1.$id.$secret.$pin")
[[ "$output" == *"agent.hub.status 418"* ]] ||
  fail "Enrollment did not reach the stand-in hub over TLS:" "$output $(cat hub.log)"
output=$(control enroll --arg "10.0.2.2:$port" --extra "token:s:hq1.$id.$secret.$wrong")
[[ "$output" == *"ApplicationVerificationFailure"* && "$output" != *"agent.hub.status"* ]] ||
  fail "The agent did not refuse a hub whose key does not match the pin:" "$output"

# The config now names the hub; the policy lists what the collectors read on this phone.
output=$(control policy-get)
for field in device.hostname device.os device.kernel device.lock health.memory health.disk net.addresses; do
  [[ "$output" == *"\"$field\""* ]] || fail "policy-get lacks $field:" "$output"
done
[[ "$output" != *'"health.cpu"'* ]] || fail "policy-get offers health.cpu:" "$output"
output=$(control policy-set --arg '{"fields":["device.uptime"],"read_only":true}')
[[ "$output" == *'"fields":["device.uptime"]'* ]] || fail "policy-set did not narrow:" "$output"
output=$(control report-now)
[[ "$output" == *'{"error":"Not enrolled"}'* ]] || fail "report-now before enrollment:" "$output"
output=$(control lights)
[[ "$output" == *"Unknown method lights"* ]] || fail "an unknown method:" "$output"

# Nothing of the app may go into a backup.
adb shell dumpsys package com.host39.headquarter | grep -q 'ALLOW_BACKUP' &&
  fail "The app allows backups:" "$(adb shell dumpsys package com.host39.headquarter | grep flags)"

echo "The agent APK enrolled through adb against the stand-in hub and refused a wrong pin"
