#!/usr/bin/env bash
# Builds the macOS package (#91, ADR-018) from a release binary with Apple's `pkgbuild`, so it runs
# on a Mac only. The package is not signed: a double-click is refused, `sudo installer` works.
# Prints the package's path.
#
#   scripts/agent-pkg.sh <version> <target> <binary> <output>
set -euo pipefail

version=${1-}
target=${2-}
binary=${3-}
output=${4-}
case "$target" in
  aarch64-apple-darwin) arch=arm64 ;;
  x86_64-apple-darwin) arch=x86_64 ;;
  *) arch= ;;
esac
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ || -z "$arch" || ! -f "$binary" || -z "$output" ]]; then
  echo "Usage: $0 <version> <target> <binary> <output>" >&2
  exit 2
fi

files="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/apps/agent/packaging/pkg"
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
chmod 0755 "$root"

program="$root/opt/headquarter-agent"
install -d -m 0755 "$program/bin" "$root/Library/LaunchDaemons"
install -m 0755 "$binary" "$program/bin/headquarter-agent"
install -m 0755 "$files/uninstall.sh" "$program/bin/uninstall.sh"
install -m 0644 "$files/../linux/config.example.json" "$program/config.example.json"
install -m 0644 "$files"/*.plist "$root/Library/LaunchDaemons/"

mkdir -p "$output"
package="$output/headquarter-agent-$version-$arch.pkg"
# `recommended` makes every file root's.
pkgbuild --identifier com.host39.headquarter.agent --version "$version" --ownership recommended \
  --install-location / --root "$root" --scripts "$files/scripts" "$package" >&2
echo "$package"
