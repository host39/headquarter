#!/usr/bin/env bash
# Checks that the agent core compiles for an Android ABI (#88, ADR-013) with Clippy, using the
# NDK's clang for aws-lc. The core builds without collectors there: Kotlin gathers the fields and
# the library around the core comes with #89, which also links and measures it.
#
#   scripts/agent-android-check.sh <target>
#
# The NDK comes from ANDROID_NDK_ROOT, else ANDROID_NDK_LATEST_HOME or ANDROID_NDK_HOME (set on
# GitHub's Ubuntu runners).
set -euo pipefail

# The minimum API level of the app (ADR-013).
api=31

target=${1-}
case "$target" in
  aarch64-linux-android) clang=aarch64-linux-android ;;
  armv7-linux-androideabi) clang=armv7a-linux-androideabi ;;
  x86_64-linux-android) clang=x86_64-linux-android ;;
  *)
    echo "Usage: $0 <aarch64-linux-android|armv7-linux-androideabi|x86_64-linux-android>" >&2
    exit 2
    ;;
esac

ndk=${ANDROID_NDK_ROOT:-${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_HOME:-}}}
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
if [[ -z "$ndk" || ! -x "$bin/$clang$api-clang" ]]; then
  echo "No Android NDK found; set ANDROID_NDK_ROOT" >&2
  exit 1
fi

variable=${target//-/_}
export "CC_$variable=$bin/$clang$api-clang"
export "AR_$variable=$bin/llvm-ar"
export "CARGO_TARGET_${variable^^}_LINKER=$bin/$clang$api-clang"

cargo clippy --locked -p headquarter-agent --lib --target "$target" --no-default-features \
  -- -D warnings
