#!/usr/bin/env bash
# Assembles an agent release (ADR-012) from built binaries: one tarball per ISA (with the
# systemd unit and install.sh, #13), a .deb for amd64, arm64 and armhf, an OpenWrt .apk for
# each OpenWrt architecture of each ISA (#14, signed when AGENT_APK_KEY is set), the manifest
# `release.json` that the release key signs, and SHA256SUMS. With ENABLE_EXE=true, Windows gets
# the bare .exe for x64 and arm64 (#93), which installs itself. With ENABLE_DMG=true, macOS gets a
# .pkg for arm64 and x86_64 (#91). Timestamps follow SOURCE_DATE_EPOCH, the time of the
# tagged commit by default, so archives can be rebuilt.
#
#   scripts/agent-release.sh <version> <binaries> <output>
#
# <binaries> holds <target>/headquarter-agent for each of the five Linux targets and with
# ENABLE_EXE=true <target>/headquarter-agent.exe for the two Windows ones. With ENABLE_DMG=true,
# <output> already holds the .pkg files that scripts/agent-pkg.sh made on a Mac.
set -euo pipefail

version=${1-}
binaries=${2-}
output=${3-}
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ || ! -d "$binaries" || -z "$output" ]]; then
  echo "Usage: $0 <version> <binaries> <output>" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct)}
mkdir -p "$output"
output=$(realpath "$output")
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT

# Target triple and the ISA name in file names and the manifest.
pairs=(
  x86_64-unknown-linux-musl:x86_64
  aarch64-unknown-linux-musl:aarch64
  armv7-unknown-linux-musleabihf:armv7
  mipsel-unknown-linux-musl:mipsel
  mips-unknown-linux-musl:mips
)
entries=()
for pair in "${pairs[@]}"; do
  target=${pair%%:*}
  isa=${pair#*:}
  binary="$binaries/$target/headquarter-agent"
  [[ -f "$binary" ]] || {
    echo "Missing $binary" >&2
    exit 1
  }
  name="headquarter-agent-$version-$isa"
  install -d -m 0755 "$stage/$name"
  install -m 0755 "$binary" "$stage/$name/headquarter-agent"
  install -m 0644 "$ROOT/LICENSE" "$stage/$name/LICENSE"
  install -m 0755 "$ROOT/apps/agent/packaging/linux/install.sh" "$stage/$name/install.sh"
  for file in headquarter-agent.service headquarter-agent-update.service \
    headquarter-agent-update.path headquarter-agent-smart.service \
    headquarter-agent-smart.timer sysusers.conf tmpfiles.conf config.example.json; do
    install -m 0644 "$ROOT/apps/agent/packaging/linux/$file" "$stage/$name/$file"
  done
  if [[ "$target" != mips* ]]; then
    for file in headquarter-agent-user-services.service headquarter-agent-user-services.timer; do
      install -m 0644 "$ROOT/apps/agent/packaging/linux/$file" "$stage/$name/$file"
    done
  fi
  tar --sort=name --format=gnu --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    -C "$stage" -cf - "$name" | gzip -n -9 > "$output/$name.tar.gz"
  entries+=("$(jq -cn --arg file "$name.tar.gz" --arg isa "$isa" --arg target "$target" \
    --arg sha256 "$(sha256sum "$output/$name.tar.gz" | cut -d' ' -f1)" \
    --argjson size "$(stat -c %s "$output/$name.tar.gz")" \
    '{file: $file, kind: "tarball", isa: $isa, target: $target, sha256: $sha256, size: $size}')")
  while read -r apk; do
    arch=$(basename "$apk" .apk)
    arch=${arch#headquarter-agent_"${version}"_}
    entries+=("$(jq -cn --arg file "$(basename "$apk")" --arg isa "$isa" --arg target "$target" \
      --arg arch "$arch" --arg sha256 "$(sha256sum "$apk" | cut -d' ' -f1)" \
      --argjson size "$(stat -c %s "$apk")" \
      '{file: $file, kind: "apk", isa: $isa, arch: $arch, target: $target, sha256: $sha256, size: $size}')")
  done < <(SOURCE_DATE_EPOCH=$epoch bash "$ROOT/scripts/agent-apk.sh" "$version" "$target" "$binary" "$output")
  case "$isa" in
    x86_64 | aarch64 | armv7) ;;
    *) continue ;;
  esac
  deb=$(SOURCE_DATE_EPOCH=$epoch bash "$ROOT/scripts/agent-deb.sh" "$version" "$target" "$binary" "$output")
  entries+=("$(jq -cn --arg file "$(basename "$deb")" --arg isa "$isa" --arg target "$target" \
    --arg arch "$(dpkg-deb -f "$deb" Architecture)" \
    --arg sha256 "$(sha256sum "$deb" | cut -d' ' -f1)" --argjson size "$(stat -c %s "$deb")" \
    '{file: $file, kind: "deb", isa: $isa, arch: $arch, target: $target, sha256: $sha256, size: $size}')")
done

# The architecture names of Windows and macOS downloads, by target.
rows=()
if [[ "${ENABLE_EXE-}" == true ]]; then
  rows+=(x86_64-pc-windows-msvc:x86_64:x64:exe aarch64-pc-windows-msvc:aarch64:arm64:exe)
fi
if [[ "${ENABLE_DMG-}" == true ]]; then
  rows+=(aarch64-apple-darwin:aarch64:arm64:pkg x86_64-apple-darwin:x86_64:x86_64:pkg)
fi
for row in "${rows[@]}"; do
  IFS=: read -r target isa arch kind <<< "$row"
  file="headquarter-agent-$version-$arch.$kind"
  [[ "$kind" != exe ]] || install -m 0644 "$binaries/$target/headquarter-agent.exe" "$output/$file"
  entries+=("$(jq -cn --arg file "$file" --arg kind "$kind" --arg isa "$isa" --arg target "$target" \
    --arg arch "$arch" --arg sha256 "$(sha256sum "$output/$file" | cut -d' ' -f1)" \
    --argjson size "$(stat -c %s "$output/$file")" \
    '{file: $file, kind: $kind, isa: $isa, arch: $arch, target: $target, sha256: $sha256, size: $size}')")
done

printf '%s\n' "${entries[@]}" | jq -s --arg version "$version" \
  '{name: "headquarter-agent", version: $version, artifacts: .}' > "$output/release.json"
(cd "$output" && shopt -s nullglob && sha256sum -- *.tar.gz *.deb *.apk *.exe *.pkg *.json > SHA256SUMS)
echo "Assembled headquarter-agent $version in $output"
