#!/usr/bin/env bash
# Builds the agent's OpenWrt packages (#14, ADR-012) from a release binary: one apk-tools 3
# package for each OpenWrt package architecture of the binary's ISA, all holding the same static
# binary, the procd init script, the UCI config, the sysupgrade keep.d entry and the package lists
# OpenWrt's default_postinst and sysupgrade read. File times follow SOURCE_DATE_EPOCH.
#
#   scripts/agent-apk.sh <version> <target> <binary> <output>
#
# Prints each package's path. With AGENT_APK_KEY (an EC P-256 private key in PEM) the packages are
# signed, and carry the feed's public key and the feed line for AGENT_FEED_URL, so `apk upgrade`
# finds later releases. Without it they are unsigned and install with --allow-untrusted (tests).
# Needs Docker: apk-tools 3 with mkpkg runs from a pinned Alpine image.
set -euo pipefail

version=${1-}
target=${2-}
binary=${3-}
output=${4-}

# The OpenWrt 25.12 package architectures each static binary runs on. ARM only where the CPU
# has the VFP the armv7 hard-float target uses; MIPS only for MIPS32r2 cores.
case "$target" in
  x86_64-unknown-linux-musl) arches=(x86_64) ;;
  aarch64-unknown-linux-musl)
    arches=(aarch64_generic aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76)
    ;;
  armv7-unknown-linux-musleabihf)
    arches=(arm_cortex-a7_neon-vfpv4 arm_cortex-a7_vfpv4 arm_cortex-a9_vfpv3-d16
      arm_cortex-a9_neon arm_cortex-a15_neon-vfpv4)
    ;;
  mipsel-unknown-linux-musl) arches=(mipsel_24kc mipsel_74kc) ;;
  mips-unknown-linux-musl) arches=(mips_24kc) ;;
  *) arches=() ;;
esac
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.?[0-9]+)?$ || ${#arches[@]} -eq 0 ||
  ! -f "$binary" || -z "$output" ]]; then
  echo "Usage: $0 <version> <musl target> <binary> <output>" >&2
  exit 2
fi
# apk versions spell a pre-release as a suffix: 1.2.0-rc.1 is 1.2.0_rc1.
apk_version=$(sed -E 's/-(alpha|beta|rc)\.?([0-9]+)$/_\1\2/' <<< "$version")-r1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
packaging="$ROOT/apps/agent/packaging/openwrt"
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct)}
feed=${AGENT_FEED_URL:-https://host39.github.io/headquarter/openwrt}
# apk-tools 3.0.9 from Alpine 3.23; OpenWrt's own apk has no mkpkg.
image=alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
mkdir -p "$output"
output=$(realpath "$output")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
chmod 0755 "$work"

signing=
if [[ -n "${AGENT_APK_KEY-}" ]]; then
  (umask 077 && printf '%s\n' "$AGENT_APK_KEY" > "$work/feed.key")
  openssl ec -in "$work/feed.key" -pubout -out "$work/feed.pem" 2>/dev/null
  signing=1
fi

for arch in "${arches[@]}"; do
  tree="$work/tree-$arch"
  install -D -m 0755 "$binary" "$tree/usr/sbin/headquarter-agent"
  install -D -m 0755 "$packaging/headquarter-agent.init" "$tree/etc/init.d/headquarter-agent"
  install -D -m 0755 "$packaging/headquarter-agent-update.init" \
    "$tree/etc/init.d/headquarter-agent-update"
  install -D -m 0600 "$packaging/headquarter-agent.config" "$tree/etc/config/headquarter-agent"
  install -D -m 0644 "$packaging/keep.d" "$tree/lib/upgrade/keep.d/headquarter-agent"
  if [[ -n "$signing" ]]; then
    install -D -m 0644 "$work/feed.pem" "$tree/etc/apk/keys/headquarter-agent.pem"
    install -d -m 0755 "$tree/etc/apk/repositories.d"
    echo "$feed/25.12/$arch/packages.adb" > "$tree/etc/apk/repositories.d/headquarter-agent.list"
    chmod 0644 "$tree/etc/apk/repositories.d/headquarter-agent.list"
  fi
  # What OpenWrt's own packages carry: the file list (default_postinst enables and starts the
  # init scripts in it) and the config files sysupgrade keeps when changed.
  lists="$tree/lib/apk/packages"
  install -d -m 0755 "$lists"
  (cd "$tree" && find . -type f -o -type l | sed 's|^\.||' | sort) > "$lists/headquarter-agent.list"
  echo /etc/config/headquarter-agent > "$lists/headquarter-agent.conffiles"
  echo "/etc/config/headquarter-agent $(sha256sum "$tree/etc/config/headquarter-agent" | cut -d' ' -f1)" \
    > "$lists/headquarter-agent.conffiles_static"
  chmod 0644 "$lists"/*
done

# Runs in the Alpine container: copies each tree to root-owned files, then mkpkg. The homepage
# lists the agent itself under `apps.host39` (modules::apps).
cat > "$work/build.sh" <<'BUILD'
set -eu
for tree in /work/tree-*; do
  arch=${tree#/work/tree-}
  stage=/tmp/stage-$arch
  cp -a "$tree" "$stage"
  chown -R 0:0 "$stage"
  find "$stage" -exec touch -h -d "@$EPOCH" {} +
  set -- --info name:headquarter-agent --info "version:$APK_VERSION" --info "arch:$arch" \
    --info "description:Headquarter device agent: reports what its owner allows to a self-hosted hub" \
    --info license:MIT --info origin:headquarter-agent \
    --info url:https://github.com/host39/headquarter \
    --info "maintainer:host39 <https://github.com/host39/headquarter/issues>" \
    --files "$stage" \
    --script post-install:/packaging/post-install \
    --script post-upgrade:/packaging/post-upgrade \
    --script pre-deinstall:/packaging/pre-deinstall \
    --output "/output/headquarter-agent_${VERSION}_$arch.apk"
  if [ -f /work/feed.key ]; then
    set -- "$@" --sign-key /work/feed.key
  fi
  SOURCE_DATE_EPOCH=$EPOCH apk mkpkg "$@"
  rm -rf "$stage"
  echo "/output/headquarter-agent_${VERSION}_$arch.apk"
done
BUILD

# The container writes as root; the packages are handed back to the caller's user.
docker run --rm --network none -e "OWNER=$(id -u):$(id -g)" -e "EPOCH=$epoch" \
  -e "VERSION=$version" -e "APK_VERSION=$apk_version" -v "$work:/work" \
  -v "$packaging:/packaging:ro" -v "$output:/output" "$image" \
  sh -c 'sh /work/build.sh && chown "$OWNER" /output/*.apk' |
  sed "s|^/output|$output|"
