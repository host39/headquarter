#!/usr/bin/env bash
# Starts a headless Android emulator for scripts/agent-android-smoke.sh and waits until it booted.
# Installs the emulator and an x86_64 system image at the minimum API level the agent supports
# when they are missing. Needs ANDROID_HOME (set on GitHub's Ubuntu runners) and KVM.
#
#   scripts/agent-android-emulator.sh
set -euo pipefail

# The app's minimum API level (ADR-013).
image="system-images;android-31;default;x86_64"

sdk=${ANDROID_HOME:?set ANDROID_HOME}
tools="$sdk/cmdline-tools/latest/bin"
yes | "$tools/sdkmanager" --licenses > /dev/null || true
"$tools/sdkmanager" --install emulator platform-tools "$image" > /dev/null
echo no | "$tools/avdmanager" create avd --force --name headquarter --package "$image" > /dev/null

export PATH="$sdk/platform-tools:$PATH"
nohup "$sdk/emulator/emulator" -avd headquarter -no-window -no-audio -no-boot-anim -no-snapshot \
  -gpu swiftshader_indirect -camera-back none -camera-front none > "${RUNNER_TEMP:-/tmp}/emulator.log" 2>&1 &

adb wait-for-device
for _ in $(seq 180); do
  [[ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == 1 ]] && break
  sleep 2
done
[[ "$(adb shell getprop sys.boot_completed | tr -d '\r')" == 1 ]] || {
  echo "The emulator did not boot" >&2
  tail -50 "${RUNNER_TEMP:-/tmp}/emulator.log" >&2
  exit 1
}
echo "Emulator booted: $(adb shell getprop ro.build.version.release | tr -d '\r')"
