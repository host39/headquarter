#!/usr/bin/env bash
# Installs the agent APK on a running emulator and drives it through adb the way an owner enrolls
# a phone (ADR-013): the control provider answers only the adb shell, the library loads, the
# Keystore seal works, the collectors run, and enrollment reaches a stand-in hub on the host over
# pinned TLS (it answers 418, so a working agent fails with `agent.hub.status 418`; with a wrong
# pin rustls must refuse the hub's certificate, ApplicationVerificationFailure). Then it uses the
# app's screens (ADR-015) against a second stand-in hub that takes the phone, and saves a picture
# of each. With a sample APK, also checks that a second app can enroll and disconnect separately.
#
#   scripts/agent-android-smoke.sh <apk> [folder for the pictures] [sample apk]
#
# Needs adb with one emulator attached whose image allows `adb root`, openssl and python3.
set -euo pipefail
[[ -z "${ANDROID_HOME-}" ]] || export PATH="$ANDROID_HOME/platform-tools:$PATH"

apk=$(realpath "${1-}")
[[ -f "$apk" ]] || {
  echo "Usage: $0 <apk>" >&2
  exit 2
}

sample_apk=
if [[ -n "${3-}" ]]; then
  sample_apk=$(realpath "$3")
  [[ -f "$sample_apk" ]] || { echo "Sample APK is missing: $sample_apk" >&2; exit 2; }
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work=$(mktemp -d)
pictures=$(realpath -m "${2-$work/pictures}")
mkdir -p "$pictures"
hubs=()
cleanup() {
  [[ ${#hubs[@]} -eq 0 ]] || kill "${hubs[@]}" 2>/dev/null || true
  rm -rf -- "$work"
}
trap cleanup EXIT
cd "$work"

control() { control_for com.host39.headquarter "$@"; }

control_for() {
  local package=$1 method=$2
  shift 2
  # adb shell hands one command line to the device's shell: single-quote each argument for it.
  local quoted=() arg
  for arg in "$@"; do quoted+=("'${arg//\'/\'\\\'\'}'"); done
  timeout 180 adb shell content call --uri "content://$package.control" \
    --method "$method" "${quoted[@]}" 2>&1
}

fail() {
  printf '%s\n%s\n' "$1" "$2" >&2
  adb logcat -d -s Headquarter AndroidRuntime:E >&2 || true
  picture failed || true
  exit 1
}

# Saves the screen, and prints its texts and controls with their places.
picture() {
  timeout 60 adb exec-out screencap -p > "$pictures/$1.png"
  echo "== $1"
  read_screen && python3 -I - <<'PYTHON'
import xml.etree.ElementTree as ET

for node in ET.parse("ui.xml").iter("node"):
    name = node.get("text") or node.get("content-desc")
    if name:
        on = " on" if node.get("checked") == "true" else ""
        print(f"{node.get('bounds')} {node.get('class').split('.')[-1]} {name}{on}")
PYTHON
}

read_screen() {
  timeout 60 adb shell uiautomator dump /data/local/tmp/ui.xml > /dev/null 2>&1 &&
    timeout 30 adb exec-out cat /data/local/tmp/ui.xml > ui.xml
}

# The middle of what the screen shows as text or as a control's description, the last one when
# several match.
find_text() {
  read_screen || return 1
  python3 -I - "$1" <<'PYTHON'
import re, sys
import xml.etree.ElementTree as ET

found = [
    node.get("bounds")
    for node in ET.parse("ui.xml").iter("node")
    if sys.argv[1] in (node.get("text"), node.get("content-desc"))
]
if not found:
    sys.exit(1)
left, top, right, bottom = map(int, re.findall(r"\d+", found[-1]))
print((left + right) // 2, (top + bottom) // 2)
PYTHON
}

expect() {
  for _ in $(seq 15); do
    find_text "$1" > spot && return
    sleep 1
  done
  fail "The screen does not show \"$1\":" "$(cat ui.xml) $(cat ./*.log)"
}

tap() {
  local x y
  expect "$1"
  read -r x y < spot
  adb shell input tap "$x" "$y"
}

open_app() { timeout 60 adb shell am start -W -n com.host39.headquarter/.Main "$@" > /dev/null; }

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
hubs+=($!)
listening() {
  for _ in $(seq 50); do
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return
    sleep 0.1
  done
}
listening "$port"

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

# The portal has a certificate from an authority of the owner's own.
openssl req -new -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -subj "/CN=Lab CA" \
  -days 30 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -keyout portal.key -out portal.csr -subj /CN=10.0.2.2 2>/dev/null
openssl x509 -req -in portal.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -out portal.crt \
  -extfile <(echo "subjectAltName=IP:10.0.2.2") 2>/dev/null
accepting=$((port + 1))
portal=$((port + 2))
python3 -I "$ROOT/scripts/agent-android-hub.py" "$accepting" hub.crt hub.key "$pin" \
  "$portal" portal.crt portal.key 2>screens.log &
hubs+=($!)
listening "$accepting"
listening "$portal"

control policy-set --arg '{"fields":null,"read_only":null}' > /dev/null
adb shell settings put global device_name Pixel

# The code's link fills the form in; nothing happens before the button is pressed.
open_app -a android.intent.action.VIEW \
  -d "'headquarter://enroll?hub=10.0.2.2:$accepting&portal=https://10.0.2.2:$portal&token=hq1.$id.$secret.$pin'"
expect "10.0.2.2:$accepting"
expect "hq1.$id.$secret.$pin"
picture enroll
grep -q enroll screens.log && fail "The link enrolled the phone by itself:" "$(cat screens.log)"
tap "Enroll This Phone"
expect "Connected"
picture this-phone
output=$(control policy-get)
[[ "$output" == *'"read_only":true'* ]] || fail "Read Only was not kept:" "$output"

tap "60 Min"
adb shell input swipe 540 1800 540 1000 500
tap "DNS Servers"
sleep 2
output=$(control policy-get)
[[ "$output" == *'"interval":3600'* && "$output" == *'"fields":['* ]] ||
  fail "The switches did not change the policy:" "$output"
[[ "$(sed 's/.*"fields":\[\([^]]*\)\].*/\1/' <<< "$output")" != *net.dns* ]] ||
  fail "DNS Servers is still shared:" "$output"

# The phone does not trust the authority until the owner installs it.
tap "Devices"
expect "Headquarter Did Not Open"
picture portal-untrusted
adb root > /dev/null
adb wait-for-device
trusted=/data/misc/user/0/cacerts-added
adb push ca.crt "/data/local/tmp/ca.crt" > /dev/null
adb shell "mkdir -p $trusted && cp /data/local/tmp/ca.crt $trusted/$(openssl x509 -in ca.crt -noout -subject_hash_old).0 &&
  chown -R system:system $trusted && chmod 755 $trusted && chmod 644 $trusted/* && restorecon -R $trusted"
adb shell am force-stop com.host39.headquarter
open_app
tap "Devices"
for _ in $(seq 20); do
  grep -q "GET /devices 200 .*HeadquarterAndroid" screens.log && break
  sleep 1
done
grep -q "GET /devices 200 .*HeadquarterAndroid" screens.log ||
  fail "The portal did not open:" "$(cat screens.log)"
sleep 3
# The page's link back brings the places of this person's role.
adb shell input tap 540 1200
expect "Connected"
expect "Devices"
find_text "Apps" > /dev/null && fail "The bar ignores the portal's places:" "$(cat ui.xml)"

adb shell cmd uimode night yes > /dev/null
expect "Connected"
picture this-phone-dark
touch removed
tap "Report Now"
expect "Enroll Again"
picture removed

# A link that names a portal on another host fills the form in, and that portal is not taken over.
rm removed
tap "Enroll Again"
open_app -a android.intent.action.VIEW \
  -d "'headquarter://enroll?hub=10.0.2.2:$accepting&portal=https://portal.invalid&token=hq1.$id.$secret.$pin'"
expect "10.0.2.2:$accepting"
tap "Enroll This Phone"
expect "Connected"
output=$(adb shell cat /data/data/com.host39.headquarter/shared_prefs/portal.xml)
[[ "$output" == *'>https://10.0.2.2<'* ]] || fail "The link chose the portal:" "$output"

echo "The agent APK enrolled through adb and through its screens, and refused a wrong pin"

# Check a scheduled job's consent, continuation after Doze and restoration after a reboot.
# JobScheduler chooses execution time on a real phone. Start the persisted job explicitly here
# so the emulator check only waits for the report, not a 15-minute scheduling window.
package=com.host39.headquarter
job=1
output=$(control policy-set --arg '{"fields":["device.uptime"],"interval":null}')
[[ "$output" == *'"fields":["device.uptime"]'* ]] || fail "Could not limit background sharing:" "$output"
touch check-consent
scheduled_report() {
  local before count
  before=$(grep -c '^CONSENT ' screens.log || true)
  timeout 30 adb shell cmd jobscheduler run -f "$package" "$job"
  for _ in $(seq 30); do
    count=$(grep -c '^CONSENT ' screens.log || true)
    if [[ "$count" -gt "$before" ]]; then
      if grep '^CONSENT ' screens.log | tail -n "+$((before + 1))" | grep -vFx 'CONSENT device.uptime'; then
        fail "The background job sent fields outside consent:" "$(grep '^CONSENT ' screens.log)"
      fi
      return
    fi
    sleep 1
  done
  fail "The scheduled job did not report:" "$(cat screens.log)"
}
timeout 30 adb shell dumpsys battery unplug > /dev/null
# The default emulator image can have deep idle disabled. Enable it and turn off the screen.
timeout 30 adb shell cmd deviceidle enable deep
timeout 30 adb shell input keyevent KEYCODE_SLEEP
timeout 30 adb shell cmd deviceidle force-idle deep
idle=
for _ in $(seq 10); do
  idle=$(timeout 30 adb shell cmd deviceidle get deep | tr -d '\r')
  [[ "$idle" == IDLE ]] && break
  sleep 1
done
[[ "$idle" == IDLE ]] || fail "The emulator did not enter deep Doze:" "$idle"
timeout 30 adb shell cmd jobscheduler get-job-state "$package" "$job"
timeout 30 adb shell dumpsys deviceidle unforce > /dev/null
timeout 30 adb shell dumpsys battery reset > /dev/null
scheduled_report

timeout 30 adb reboot
timeout 60 adb wait-for-device
booted() { [[ "$(timeout 10 adb shell getprop sys.boot_completed | tr -d '\r')" == 1 ]]; }
for _ in $(seq 90); do
  booted && break
  sleep 2
done
booted || fail "The emulator did not boot again:" ""
timeout 30 adb shell input keyevent 82
# Check before calling the app or its control provider. The reboot itself must restore the job.
timeout 30 adb shell cmd jobscheduler get-job-state "$package" "$job"
scheduled_report
rm check-consent
echo "The scheduled agent job reported the consented field after Doze and reboot"


if [[ -n "$sample_apk" ]]; then
  # The earlier portal check needed root. The embedded provider must work from the adb shell.
  adb unroot > /dev/null
  timeout 60 adb wait-for-device
  timeout 300 adb install -r "$sample_apk"
  sample=com.host39.headquarter.sample
  standalone_status=$(control status)
  fingerprint() { sed -n 's/.*"fingerprint":"\([^"]*\)".*/\1/p' <<< "$1"; }
  standalone_key=$(fingerprint "$standalone_status")
  [[ -n "$standalone_key" ]] || fail "No standalone fingerprint:" "$standalone_status"

  output=$(control_for "$sample" status)
  [[ "$output" == *'{"ok":{"enrolled":false}}'* ]] || fail "Sample was already enrolled:" "$output"
  sample_id=$(head -c 9 /dev/urandom | encode)
  sample_secret=$(head -c 16 /dev/urandom | encode)
  output=$(control_for "$sample" enroll --arg "10.0.2.2:$accepting" \
    --extra "token:s:hq1.$sample_id.$sample_secret.$pin")
  sample_key=$(fingerprint "$output")
  [[ "$output" == *'"state":"active"'* && -n "$sample_key" && "$sample_key" != "$standalone_key" ]] ||
    fail "Sample did not enroll with its own key:" "$output"
  output=$(control_for "$sample" policy-set --arg '{"fields":["device.uptime"],"read_only":true}')
  [[ "$output" == *'"fields":["device.uptime"]'* ]] || fail "Sample did not accept policy:" "$output"
  output=$(control_for "$sample" report-now)
  [[ "$output" == *'"state":"active"'* ]] || fail "Sample did not report:" "$output"
  for _ in 1 2; do
    output=$(control_for "$sample" disconnect)
    [[ "$output" == *'{"ok":{"enrolled":false}}'* ]] || fail "Sample did not disconnect:" "$output"
  done
  output=$(control_for "$sample" status)
  [[ "$output" == *'{"ok":{"enrolled":false}}'* ]] || fail "Sample retained an enrollment:" "$output"
  output=$(control status)
  [[ "$(fingerprint "$output")" == "$standalone_key" ]] ||
    fail "Sample disconnect changed standalone enrollment:" "$output"
  echo "The standalone and sample APKs enrolled side by side with separate device keys"
fi
