#!/bin/sh
# Build the generated imports of the official @rsauth/vault browser wrapper.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
bindgen=0.2.130

case "${1:-}" in
  --bindgen-version) printf '%s\n' "$bindgen"; exit 0 ;;
  --install-tools)
    rustup target add wasm32-unknown-unknown
    cargo install --locked wasm-bindgen-cli --version "=$bindgen"
    exit 0
    ;;
esac

# Use the wrapper's Git revision for the source archive. Update its checksum with the dependency.
revision=$(sed -n 's|^ *"@rsauth/vault": "github:atb00ker/rsauth#\([0-9a-f]\{40\}\)&path:packages/vault",*$|\1|p' \
  "$root/apps/web/package.json")
archive_checksum=8ed42890074b14d381443823412c65e4678009fcee55140f5a4a8b22ceaf489c
if [ -z "$revision" ]; then
  printf '%s\n' 'The @rsauth/vault dependency must pin an RSAuth Git revision.' >&2
  exit 1
fi

build="$root/target/rsauth-vault"
pkg="$build/pkg"
module=rsauth_vault_wasm
stamp="$revision $archive_checksum $bindgen"
if [ -s "$pkg/$module.js" ] && [ -s "$pkg/$module.d.ts" ] && \
   [ -s "$pkg/${module}_bg.wasm" ] && [ -s "$pkg/${module}_bg.wasm.d.ts" ] && \
   [ "$(cat "$pkg/source" 2>/dev/null || true)" = "$stamp" ]; then
  exit 0
fi

if [ "$(wasm-bindgen --version 2>/dev/null || true)" != "wasm-bindgen $bindgen" ]; then
  printf 'Install wasm-bindgen %s and the Rust wasm32 target with `make tools`.\n' "$bindgen" >&2
  exit 1
fi

# Keep the caller's toolchain and its installed target when entering the upstream archive.
# The archive has its own rust-toolchain.toml, which can select a different Rust installation.
toolchain=$(rustup show active-toolchain)
toolchain=${toolchain%% *}

mkdir -p "$build" "$pkg"
work=$(mktemp -d "$build/work.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
archive="$work/rsauth.tar.gz"
curl --fail --silent --show-error --location --retry 3 \
  "https://codeload.github.com/atb00ker/rsauth/tar.gz/$revision" --output "$archive"
if command -v sha256sum >/dev/null 2>&1; then
  printf '%s  %s\n' "$archive_checksum" "$archive" | sha256sum -c -
else
  printf '%s  %s\n' "$archive_checksum" "$archive" | shasum -a 256 -c -
fi
tar -xzf "$archive" -C "$work"

CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$build/cargo}"
case "$CARGO_TARGET_DIR" in
  /*) ;;
  *) CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR" ;;
esac
export CARGO_TARGET_DIR
(
  cd "$work/rsauth-$revision"
  # Match the release settings upstream requires to retain the target features section.
  RUSTUP_TOOLCHAIN="$toolchain" CARGO_PROFILE_RELEASE_STRIP=false CARGO_PROFILE_RELEASE_LTO=true \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 cargo build --locked --release \
    --target wasm32-unknown-unknown -p rsauth-vault-wasm
)
wasm-bindgen --target web --out-dir "$work/pkg" \
  "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/$module.wasm"
printf '%s\n' "$stamp" > "$work/pkg/source"
mv "$work/pkg/"*.js "$work/pkg/"*.ts "$work/pkg/"*.wasm "$pkg/"
mv "$work/pkg/source" "$pkg/source"
