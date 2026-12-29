#!/usr/bin/env bash
# Builds the agent's .deb (#13, ADR-012) from a release binary: the binary, the hardened systemd
# unit, the sysusers.d and tmpfiles.d entries and the maintainer scripts in
# apps/agent/packaging/linux. File times follow SOURCE_DATE_EPOCH, the time of the current commit
# by default, so the package can be rebuilt byte for byte.
#
#   scripts/agent-deb.sh <version> <target> <binary> <output>
#
# Prints the package's path. Needs dpkg-deb.
set -euo pipefail

version=${1-}
target=${2-}
binary=${3-}
output=${4-}
case "$target" in
  x86_64-unknown-linux-musl) arch=amd64 ;;
  aarch64-unknown-linux-musl) arch=arm64 ;;
  armv7-unknown-linux-musleabihf) arch=armhf ;;
  *) arch= ;;
esac
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ || -z "$arch" || ! -f "$binary" || -z "$output" ]]; then
  echo "Usage: $0 <version> <x86_64|aarch64|armv7 musl target> <binary> <output>" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
packaging="$ROOT/apps/agent/packaging/linux"
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct)}
export SOURCE_DATE_EPOCH=$epoch
mkdir -p "$output"
output=$(realpath "$output")
tree=$(mktemp -d)
trap 'rm -rf -- "$tree"' EXIT
chmod 0755 "$tree"

install -D -m 0755 "$binary" "$tree/usr/bin/headquarter-agent"
install -D -m 0644 "$packaging/headquarter-agent.service" \
  "$tree/usr/lib/systemd/system/headquarter-agent.service"
for unit in headquarter-agent-update.service headquarter-agent-update.path \
  headquarter-agent-smart.service headquarter-agent-smart.timer; do
  install -D -m 0644 "$packaging/$unit" "$tree/usr/lib/systemd/system/$unit"
done
for unit in headquarter-agent-user-services.service headquarter-agent-user-services.timer; do
  install -D -m 0644 "$packaging/$unit" "$tree/usr/lib/systemd/user/$unit"
done
install -D -m 0644 "$packaging/sysusers.conf" "$tree/usr/lib/sysusers.d/headquarter-agent.conf"
install -D -m 0644 "$packaging/tmpfiles.conf" "$tree/usr/lib/tmpfiles.d/headquarter-agent.conf"
install -D -m 0644 "$ROOT/LICENSE" "$tree/usr/share/doc/headquarter-agent/copyright"
install -D -m 0644 "$packaging/config.example.json" \
  "$tree/usr/share/doc/headquarter-agent/config.example.json"
install -d -m 0755 "$tree/DEBIAN"
for script in postinst prerm postrm; do
  install -m 0755 "$packaging/deb/$script" "$tree/DEBIAN/$script"
done

# The homepage lists the agent itself under `apps.host39` (modules::apps).
size=$(du -k -s --exclude=DEBIAN "$tree" | cut -f1)
cat > "$tree/DEBIAN/control" <<CONTROL
Package: headquarter-agent
Version: $version
Architecture: $arch
Maintainer: host39 <https://github.com/host39/headquarter/issues>
Installed-Size: $size
Depends: systemd (>= 247)
Section: admin
Priority: optional
Homepage: https://github.com/host39/headquarter
Description: Headquarter device agent
 Reports the values its owner allows (device, health, network and host39 apps)
 to a self-hosted Headquarter hub over mutual TLS, from one small static binary
 running as its own unprivileged user.
CONTROL
chmod 0644 "$tree/DEBIAN/control"

find "$tree" -exec touch --no-dereference --date="@$epoch" {} +
deb="$output/headquarter-agent_${version}_$arch.deb"
dpkg-deb --root-owner-group -Zxz --build "$tree" "$deb" >/dev/null
echo "$deb"
