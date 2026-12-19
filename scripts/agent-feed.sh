#!/usr/bin/env bash
# Adds a release's OpenWrt packages to the signed apk feed (#14, ADR-012) and re-signs its
# indexes. The feed is a static tree, `<feed>/25.12/<arch>/packages.adb` beside the packages; each
# architecture keeps the new release and the one before it, so a rollback can reinstall it.
#
#   AGENT_APK_KEY=<PEM> scripts/agent-feed.sh <release> <feed>
#
# <release> holds headquarter-agent_<version>_<arch>.apk files from scripts/agent-apk.sh, signed
# with the same key. Needs Docker (apk mkndx from a pinned Alpine image).
set -euo pipefail

release=${1-}
feed=${2-}
if [[ ! -d "$release" || -z "$feed" || -z "${AGENT_APK_KEY-}" ]]; then
  echo "Usage: AGENT_APK_KEY=<PEM> $0 <release> <feed>" >&2
  exit 2
fi

image=alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
series=25.12
mkdir -p "$feed/$series"
feed=$(realpath "$feed")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
(umask 077 && printf '%s\n' "$AGENT_APK_KEY" > "$work/feed.key")
mkdir "$work/keys"
openssl ec -in "$work/feed.key" -pubout -out "$work/keys/headquarter-agent.pem" 2>/dev/null
chmod 0755 "$work" "$work/keys"

shopt -s nullglob
packages=("$release"/headquarter-agent_*_*.apk)
if [[ ${#packages[@]} -eq 0 ]]; then
  echo "No packages in $release" >&2
  exit 1
fi
for package in "${packages[@]}"; do
  name=$(basename "$package" .apk)
  arch=${name#headquarter-agent_*_}
  version=${name#headquarter-agent_}
  version=${version%_"$arch"}
  apk_version=$(sed -E 's/-(alpha|beta|rc)\.?([0-9]+)$/_\1\2/' <<< "$version")-r1
  install -D -m 0644 "$package" "$feed/$series/$arch/headquarter-agent-$apk_version.apk"
done

# Keep the two newest versions per architecture, then index each directory.
for directory in "$feed/$series"/*/; do
  mapfile -t old < <(cd "$directory" && printf "%s\n" headquarter-agent-*.apk | sort -V | head -n -2)
  for file in "${old[@]}"; do
    rm -f -- "$directory$file"
  done
done
docker run --rm --network none -e "OWNER=$(id -u):$(id -g)" -v "$work:/work:ro" \
  -v "$feed/$series:/feed" "$image" sh -c '
    set -eu
    for directory in /feed/*/; do
      arch=$(basename "$directory")
      # Every package must carry a signature of the feed key.
      apk mkndx --keys-dir /work/keys --arch "$arch" --sign-key /work/feed.key --description "Headquarter agent" \
        --output "$directory/packages.adb" "$directory"headquarter-agent-*.apk
      chown "$OWNER" "$directory/packages.adb"
      echo "$directory"
    done'
install -m 0644 "$work/keys/headquarter-agent.pem" "$feed/headquarter-agent.pem"
echo "Feed updated in $feed"
