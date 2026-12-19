#!/usr/bin/env bash
# Installs an agent OpenWrt package in an OpenWrt 25.12 root file system (Docker) and
# checks what a router would see (#14): the files and their modes, the service enabled but not
# started before enrollment, the agent reading the UCI config and reporting the router fields,
# an upgrade that keeps a changed config, and a removal that keeps the config and identity.
# Prints the installed size and the agent's peak memory while sampling. When run as root on a
# kernel with WireGuard and `wg` installed, it also reads the peers of a throwaway WireGuard
# interface over generic netlink, from the OpenWrt container on the host's network.
#
#   scripts/agent-openwrt-check.sh <x86_64 or mips_24kc .apk>
#
# mips_24kc (big-endian MIPS, the ath79 routers) runs under qemu-user through binfmt_misc: install
# qemu-user-static, or qemu-user with binfmt support, first.
set -euo pipefail

package=${1-}
# openwrt/rootfs:<arch>-openwrt-25.12
case "$package" in
  *_x86_64.apk)
    image=openwrt/rootfs@sha256:4371214a00430820c03d0274a074e6d63fe4575d7624d71c090d00673260d2b5
    ;;
  *_mips_24kc.apk)
    image=openwrt/rootfs@sha256:f8d9ede750464b3d983f5ef99758cb609eeca9f26e9bf8b11d6c8b7bab59fe35
    ;;
  *) image= ;;
esac
if [[ ! -f "$package" || -z "$image" ]]; then
  echo "Usage: $0 <headquarter-agent_<version>_<x86_64|mips_24kc>.apk>" >&2
  exit 2
fi
package=$(realpath "$package")

docker run --rm --network none -v "$package:/tmp/agent.apk:ro" "$image" sh -euc '
  fail() { echo "FAIL: $*" >&2; exit 1; }
  # No procd in a container: the init script runs under rc.common, ubus calls are stubbed.
  mkdir -p /var/lock /var/run

  apk add --allow-untrusted --no-network /tmp/agent.apk > /dev/null 2>&1 || {
    apk add --allow-untrusted --no-network /tmp/agent.apk; fail "apk add"; }
  for file in /usr/sbin/headquarter-agent /etc/init.d/headquarter-agent; do
    [ -x "$file" ] || fail "$file is not executable"
  done
  ls -l /etc/config/headquarter-agent | grep -q "^-rw------- " || fail "config mode"
  [ -f /lib/upgrade/keep.d/headquarter-agent ] || fail "keep.d entry"
  ls /etc/rc.d/S99headquarter-agent > /dev/null || fail "service not enabled"
  grep -qx /etc/init.d/headquarter-agent /lib/apk/packages/headquarter-agent.list || fail "file list"
  echo "installed: $(apk info -s headquarter-agent 2>/dev/null | sed -n 2p)"

  # Not enrolled: start does nothing and says why.
  message=$(/etc/init.d/headquarter-agent start 2>&1 || true)
  echo "$message" | grep -q "not enrolled" || fail "start before enrollment: $message"
  headquarter-agent status | grep -qx "Not enrolled" || fail "status without enrollment"

  # The config is UCI: the agent reads it, refuses a typo, and samples the router fields.
  uci -q set headquarter-agent.agent.hubb=x && uci commit headquarter-agent
  headquarter-agent sample > /dev/null 2>&1 && fail "accepted an unknown option"
  uci -q delete headquarter-agent.agent.hubb
  uci set headquarter-agent.agent.hub=192.0.2.1:3443
  uci add_list headquarter-agent.agent.field=device.hostname
  uci add_list headquarter-agent.agent.field=router.firewall
  uci add_list headquarter-agent.agent.field=router.hosts
  uci add_list headquarter-agent.agent.field=router.leases
  uci commit headquarter-agent
  uci add dhcp host > /dev/null
  uci set dhcp.@host[-1].name=printer
  uci set dhcp.@host[-1].ip=192.168.1.20
  uci commit dhcp
  printf "1766200000 02:1a:2b:3c:4d:5e 192.168.1.101 phone *\n" > /tmp/dhcp.leases
  headquarter-agent sample > /tmp/sample.json & pid=$!
  peak=0
  while kill -0 $pid 2> /dev/null; do
    now=$(sed -n "s/^VmHWM:[[:space:]]*\([0-9]*\).*/\1/p" /proc/$pid/status 2> /dev/null || true)
    [ -n "$now" ] && [ "$now" -gt "$peak" ] && peak=$now
  done
  wait $pid || fail "sample"
  cat /tmp/sample.json
  for text in "\"router.firewall\"" "\"zone\": \"wan\"" "\"name\": \"printer\"" \
    "\"hostname\": \"phone\"" "\"device.hostname\""; do
    grep -q "$text" /tmp/sample.json || fail "sample lacks $text"
  done
  grep -q "\"net.dns\"" /tmp/sample.json && fail "sample has a field the config left out"
  echo "sample peak memory (VmHWM, last read): ${peak} KiB"

  # An upgrade (the same package again) keeps the changed config; removal keeps config and state.
  mkdir -p /etc/headquarter-agent && echo "{}" > /etc/headquarter-agent/state.json
  apk fix --allow-untrusted --no-network --reinstall headquarter-agent > /dev/null 2>&1 || true
  [ "$(uci get headquarter-agent.agent.hub)" = 192.0.2.1:3443 ] || fail "upgrade lost the config"
  apk del headquarter-agent > /dev/null 2>&1 || fail "apk del"
  [ -e /usr/sbin/headquarter-agent ] && fail "binary left after removal"
  [ -e /etc/rc.d/S99headquarter-agent ] && fail "service still enabled after removal"
  [ -f /etc/headquarter-agent/state.json ] || fail "removal deleted the identity"
  echo "OpenWrt package checks passed"
'

# WireGuard peers through the real kernel: the container shares the host's network namespace.
if [[ $(id -u) -eq 0 ]] && command -v wg > /dev/null && ip link add hq-check0 type wireguard 2> /dev/null; then
  trap 'ip link del hq-check0 2> /dev/null || true' EXIT
  peer=$(wg genkey | wg pubkey)
  wg set hq-check0 private-key <(wg genkey) peer "$peer" endpoint 192.0.2.7:51820 allowed-ips 10.99.0.2/32
  docker run --rm --network host --cap-drop ALL --cap-add NET_ADMIN -e "PEER=$peer" \
    -v "$package:/tmp/agent.apk:ro" "$image" sh -euc '
      apk add --allow-untrusted --no-network /tmp/agent.apk > /dev/null 2>&1
      uci set headquarter-agent.agent.hub=192.0.2.1:3443
      uci add_list headquarter-agent.agent.field=router.peers
      uci commit headquarter-agent
      headquarter-agent sample > /tmp/sample.json
      grep -q "\"key\": \"$PEER\"" /tmp/sample.json &&
        grep -q "\"endpoint\": \"192.0.2.7:51820\"" /tmp/sample.json &&
        grep -q "\"interface\": \"hq-check0\"" /tmp/sample.json ||
        { cat /tmp/sample.json; echo "FAIL: WireGuard peer not reported" >&2; exit 1; }
      echo "WireGuard peers read over generic netlink"'
else
  echo "WireGuard check skipped: needs root, wg and a kernel with WireGuard"
fi
