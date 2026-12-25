#!/usr/bin/env bash
# Compares two macOS packages of one release build (ADR-012): every file, script and permission
# inside must be the same. The packages themselves differ, because Apple's format holds times.
# Needs bsdtar (libarchive-tools), which reads the package and the archives inside it.
#
#   scripts/agent-pkg-compare.sh <first.pkg> <second.pkg>
set -euo pipefail

if [[ ! -f "${1-}" || ! -f "${2-}" ]]; then
  echo "Usage: $0 <first.pkg> <second.pkg>" >&2
  exit 2
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# Unpacks package $1 into $2: the files and, in `$2.modes`, each one's mode and owner.
unpack() {
  local package=$1 out=$2 part
  mkdir -p "$out/outer"
  bsdtar -xf "$package" -C "$out/outer"
  for part in Payload Scripts; do
    [[ -f "$out/outer/$part" ]] || {
      echo "No $part in $package" >&2
      exit 1
    }
    mkdir "$out/$part"
    bsdtar -xpf "$out/outer/$part" -C "$out/$part"
    bsdtar -tvf "$out/outer/$part" | awk -v part="$part" '{ print part, $1, $3, $4, $NF }'
  done > "$out.modes"
  cp "$out/outer/PackageInfo" "$out/PackageInfo"
  # The archives are compared by what they hold, and the bill of materials holds times.
  rm -rf -- "$out/outer"
}

unpack "$1" "$work/first"
unpack "$2" "$work/second"
if ! diff -r --no-dereference "$work/first" "$work/second" || ! diff "$work/first.modes" "$work/second.modes"; then
  echo "The two builds of $(basename "$1") differ" >&2
  exit 1
fi
