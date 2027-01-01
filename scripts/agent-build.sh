#!/usr/bin/env bash
# Builds one agent release binary (ADR-007): a static musl binary on the pinned nightly with a
# size-optimized standard library, linked by Zig through cargo-zigbuild, with the dependency list
# embedded by cargo-auditable (ADR-012). The Windows programs (ADR-017) build the same way on
# Windows, in Git Bash, with Microsoft's linker. The macOS ones (ADR-018) do on a Mac, with
# Apple's. Prints the binary's path.
#
#   scripts/agent-build.sh <target>
#
# Needs rustup and cargo-auditable; for Linux also cargo-zigbuild and Zig (`zig` or the `ziglang`
# Python package), for Windows the Visual Studio build tools (with clang for arm64), for macOS
# Xcode's command line tools.
set -euo pipefail

# The one pinned nightly of every agent release build; the hub stays on stable.
NIGHTLY=nightly-2026-12-18
TARGETS=(
  x86_64-unknown-linux-musl
  aarch64-unknown-linux-musl
  armv7-unknown-linux-musleabihf
  mipsel-unknown-linux-musl
  mips-unknown-linux-musl
  x86_64-pc-windows-msvc
  aarch64-pc-windows-msvc
  x86_64-apple-darwin
  aarch64-apple-darwin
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

# Paths as the compiler sees them, which on Windows are not Git Bash's.
native() { if [[ "$target" == *-windows-* ]]; then cygpath -w "$1"; else echo "$1"; fi; }

flags=(
  # Abort on panic without formatting the message (ADR-007's "immediate abort").
  -Zunstable-options -Cpanic=immediate-abort
  # The same bytes from any checkout path, home directory or toolchain location (ADR-012).
  "--remap-path-prefix=$(native "$ROOT")=/headquarter"
  "--remap-path-prefix=$(native "${CARGO_HOME:-$HOME/.cargo}")=/cargo"
  "--remap-path-prefix=$(native "$sysroot")=/rustc"
)
build=zigbuild
suffix=
case "$target" in
  # The C runtime inside the program, so it runs on a Windows without Visual C++'s, and no
  # timestamp in its header. aws-lc brings its assembly built, so no NASM is needed.
  *-windows-msvc)
    flags+=(-Ctarget-feature=+crt-static -Clink-arg=/Brepro)
    export AWS_LC_SYS_PREBUILT_NASM=1
    build=build
    suffix=.exe
    ;;
  # The oldest macOS a release runs on, for Rust and for aws-lc's C code.
  *-apple-darwin)
    export MACOSX_DEPLOYMENT_TARGET=13.0
    build=build
    ;;
  # Zig brings musl's start files; the toolchain has none for a target without a prebuilt std.
  *) flags+=(-Clink-self-contained=no) ;;
esac
# Thumb-2 is part of ARMv7 and keeps the full Linux agent within this target's budget.
if [[ "$target" == armv7-unknown-linux-musleabihf ]]; then
  flags+=(-Ctarget-feature=+thumb-mode)
fi

build_args=(--locked -p headquarter-agent --profile agent --target "$target")
if [[ "$target" == mips* ]]; then
  # MIPS static PIE binaries crashed at TLS setup in the ADR-007 spike.
  flags+=(-Crelocation-model=static)
  # These router releases keep the standard collectors and omit the systemd user exporter.
  build_args+=(--no-default-features --features standard)
fi

case "$target" in
  # The Linux firewall reads still require explicitly configured local Palladium sockets.
  x86_64-unknown-linux-musl|aarch64-unknown-linux-musl)
    build_args+=(--features palladium)
    # Release panics abort immediately, so the C dependencies need no unwind tables.
    export TARGET_CFLAGS="${TARGET_CFLAGS:+$TARGET_CFLAGS }-fno-asynchronous-unwind-tables -fno-unwind-tables"
    ;;
esac

CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${flags[*]}")" rustup run "$NIGHTLY" cargo auditable "$build" \
  "${build_args[@]}" \
  -Zbuild-std=std,panic_abort -Zbuild-std-features=optimize_for_size >&2

echo "${CARGO_TARGET_DIR:-$ROOT/target}/$target/agent/headquarter-agent$suffix"
