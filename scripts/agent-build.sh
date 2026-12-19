#!/usr/bin/env bash
# Builds one agent release binary (ADR-007): a static musl binary on the pinned nightly with a
# size-optimized standard library, linked by Zig through cargo-zigbuild, with the dependency list
# embedded by cargo-auditable (ADR-012). Prints the binary's path.
#
#   scripts/agent-build.sh <target>
#
# Needs rustup, cargo-zigbuild, cargo-auditable and Zig (`zig` or the `ziglang` Python package).
set -euo pipefail

# The one pinned nightly of every agent release build; the hub stays on stable.
NIGHTLY=nightly-2026-12-18
TARGETS=(
  x86_64-unknown-linux-musl
  aarch64-unknown-linux-musl
  armv7-unknown-linux-musleabihf
  mipsel-unknown-linux-musl
  mips-unknown-linux-musl
)

target=${1-}
if [[ ! " ${TARGETS[*]} " =~ [[:space:]]${target}[[:space:]] ]]; then
  echo "Usage: $0 <target>, one of: ${TARGETS[*]}" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! rustup run "$NIGHTLY" rustc --version >/dev/null 2>&1; then
  rustup toolchain install "$NIGHTLY" --profile minimal --component rust-src >&2
fi
sysroot=$(rustup run "$NIGHTLY" rustc --print sysroot)
# The standard library is built from source, so the target has no prebuilt library directory;
# creating the empty one keeps the linker from warning about it.
mkdir -p "$sysroot/lib/rustlib/$target/lib"

flags=(
  # Abort on panic without formatting the message (ADR-007's "immediate abort").
  -Zunstable-options -Cpanic=immediate-abort
  # Zig brings musl's start files; the toolchain has none for a target without a prebuilt std.
  -Clink-self-contained=no
  # The same bytes from any checkout path, home directory or toolchain location (ADR-012).
  "--remap-path-prefix=$ROOT=/headquarter"
  "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
  "--remap-path-prefix=$sysroot=/rustc"
)
# MIPS static PIE binaries crashed at TLS setup in the ADR-007 spike: link them as static non-PIE.
[[ "$target" != mips* ]] || flags+=(-Crelocation-model=static)

CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${flags[*]}")" rustup run "$NIGHTLY" cargo auditable zigbuild \
  --locked -p headquarter-agent --profile agent --target "$target" \
  -Zbuild-std=std,panic_abort -Zbuild-std-features=optimize_for_size >&2

echo "${CARGO_TARGET_DIR:-$ROOT/target}/$target/agent/headquarter-agent"
