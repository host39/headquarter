#!/usr/bin/env bash
# Checks and builds the Android agent library for one ABI (ADR-013): Clippy on the library and the
# agent core under the NDK's clang, then `libheadquarter.so` with the size profile, linked for
# 16 KB pages and placed where the app's Gradle build picks it up. Prints the library's path.
#
#   scripts/agent-android.sh <target>
#
# The NDK comes from ANDROID_NDK_ROOT, else ANDROID_NDK_LATEST_HOME or ANDROID_NDK_HOME (set on
# GitHub's Ubuntu runners).
set -euo pipefail

# The minimum API level of the app (ADR-013).
api=31

target=${1-}
case "$target" in
  aarch64-linux-android) clang=aarch64-linux-android abi=arm64-v8a ;;
  armv7-linux-androideabi) clang=armv7a-linux-androideabi abi=armeabi-v7a ;;
  x86_64-linux-android) clang=x86_64-linux-android abi=x86_64 ;;
  *)
    echo "Usage: $0 <aarch64-linux-android|armv7-linux-androideabi|x86_64-linux-android>" >&2
    exit 2
    ;;
esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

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

cargo clippy --locked -p headquarter-agent-android --target "$target" -- -D warnings >&2

flags=(
  # Android 15 and later phones may use 16 KB memory pages.
  -Clink-arg=-Wl,-z,max-page-size=16384
  # The same bytes from any checkout path or home directory (ADR-012).
  "--remap-path-prefix=$ROOT=/headquarter"
  "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
)
CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${flags[*]}")" cargo build --locked \
  -p headquarter-agent-android --lib --profile agent --target "$target" >&2

library="${CARGO_TARGET_DIR:-$ROOT/target}/$target/agent/libheadquarter.so"
destination="$ROOT/apps/agent-android/agent/build/jniLibs/$abi"
mkdir -p "$destination"
cp "$library" "$destination/"
echo "$destination/libheadquarter.so"
