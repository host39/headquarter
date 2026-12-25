#!/usr/bin/env bash
# Installs an agent OpenWrt package in an OpenWrt 25.12 root file system (Docker) and
# checks what a router would see (#14): the files and their modes, the service enabled but not
# started before enrollment, the agent reading the UCI config and reporting the router fields,
# the host entry, DNS and route changes through the real uci (#30), tailnet.refresh through a
# stand-in ZTNET command, an upgrade that keeps a changed config, and a removal that keeps the
# config and identity. With the same package in a newer version, also that `apk upgrade` takes it
# from a feed after an installation from a file.
# Prints the installed size and the agent's peak memory while sampling. When run as root on a
# kernel with WireGuard and `wg` installed, it also reads the peers of a throwaway WireGuard
# interface over generic netlink, from the OpenWrt container on the host's network.
#
#   scripts/agent-openwrt-check.sh <x86_64 or mips_24kc .apk> <newer version of it>
#
# mips_24kc (big-endian MIPS, the ath79 routers) runs under qemu-user through binfmt_misc: install
# qemu-user-static, or qemu-user with binfmt support, first.
set -euo pipefail

package=${1-}
newer=${2-}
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
if [[ ! -f "$package" || ! -f "$newer" || -z "$image" ]]; then
  echo "Usage: $0 <headquarter-agent_<version>_<x86_64|mips_24kc>.apk> <newer version>" >&2
  exit 2
fi
package=$(realpath "$package")
newer=$(realpath "$newer")

# A local feed holding the newer version. OpenWrt's apk has no mkndx, so Alpine's writes it.
feed=$(mktemp -d)
trap 'rm -rf -- "$feed"' EXIT
chmod 0755 "$feed"
version=$(sed -E 's/^headquarter-agent_(.*)_(x86_64|mips_24kc)\.apk$/\1/' <<< "$(basename "$newer")")
case "$package" in
  *_x86_64.apk) arch=x86_64 ;;
  *) arch=mips_24kc ;;
esac
install -m 0644 "$newer" "$feed/headquarter-agent-$version-r1.apk"
docker run --rm --network none -v "$feed:/feed" -e "ARCH=$arch" -e "OWNER=$(id -u):$(id -g)" \
  alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 \
  sh -c 'apk mkndx --allow-untrusted --arch "$ARCH" -o /feed/packages.adb /feed/*.apk &&
    chown "$OWNER" /feed/packages.adb' > /dev/null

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

  # Changes (#30) through the real uci. No procd or netifd runs in a container, so ubus and the
  # dnsmasq init script are stand-ins that log their calls, and the kernel never gets the route.
  cat > /bin/ubus << \STUB
#!/bin/sh
echo "ubus $*" >> /tmp/calls
[ "$*" != "call network.interface dump" ] ||
  echo "{\"interface\": [{\"interface\": \"lan\", \"up\": true, \"ipv4-address\": [{\"address\": \"192.168.1.1\", \"mask\": 24}]}]}"
STUB
  cat > /etc/init.d/dnsmasq << \STUB
#!/bin/sh
echo "dnsmasq $*" >> /tmp/calls
STUB
  chmod +x /bin/ubus /etc/init.d/dnsmasq
  printf "config interface lan\n\toption device br-lan\n\toption proto static\n" > /etc/config/network
  host="{\"op\": \"put\", \"name\": \"tv.lan\", \"address\": \"192.168.1.40\"}"
  apply() { headquarter-agent apply "$@" 2> /dev/null || true; }
  apply hosts.entries "$host" | grep -q "policy.device_off" || fail "a change the config does not allow ran"
  for capability in dns.servers hosts.entries routes.static; do
    uci add_list headquarter-agent.agent.capability=$capability
  done
  uci commit headquarter-agent
  apply hosts.entries "$host" | grep -qx "{\"outcome\":\"applied\"}" || fail "host entry not applied"
  uci show dhcp | grep -q "=domain" && [ "$(uci get dhcp.@domain[-1].ip)" = 192.168.1.40 ] ||
    fail "host entry not in /etc/config/dhcp"
  grep -qx "dnsmasq reload" /tmp/calls || fail "dnsmasq not reloaded"
  apply dns.servers "{\"servers\": [\"9.9.9.9\"]}" | grep -q applied || fail "DNS servers not applied"
  [ "$(uci get dhcp.@dnsmasq[0].server)" = 9.9.9.9 ] && [ "$(uci get dhcp.@dnsmasq[0].noresolv)" = 1 ] ||
    fail "DNS servers not in /etc/config/dhcp"
  outcome=$(apply routes.static "{\"op\": \"put\", \"target\": \"10.10.0.0/16\", \"gateway\": \"192.168.1.5\"}")
  echo "$outcome" | grep -q "not in the routing table; is lan up" || fail "route outcome: $outcome"
  [ "$(uci get network.@route[0].target) $(uci get network.@route[0].gateway) $(uci get network.@route[0].interface)" = \
    "10.10.0.0/16 192.168.1.5 lan" ] || fail "route not in /etc/config/network"
  grep -qx "ubus call network reload" /tmp/calls || fail "network not reloaded"
  # tailnet.refresh runs the ztnet command, and only where ZTNET is installed.
  uci add_list headquarter-agent.agent.capability=tailnet.refresh && uci commit headquarter-agent
  apply tailnet.refresh "{}" | grep -q refused || fail "tailnet.refresh ran without ZTNET"
  printf "#!/bin/sh\necho \"ztnet \$*\" >> /tmp/calls\n" > /usr/sbin/ztnet && chmod +x /usr/sbin/ztnet
  apply tailnet.refresh "{}" | grep -qx "{\"outcome\":\"applied\"}" || fail "tailnet.refresh not applied"
  grep -qx "ztnet refresh" /tmp/calls || fail "ztnet refresh not run"
  rm /usr/sbin/ztnet
  # Edits someone else staged are never committed along; a Read Only device runs nothing.
  uci set dhcp.@dnsmasq[0].domain=staged
  apply hosts.entries "$(echo "$host" | sed s/40/41/)" | grep -q "uncommitted uci changes" ||
    fail "committed staged edits"
  uci revert dhcp
  [ "$(uci get dhcp.@dnsmasq[0].domain)" = lan ] || fail "staged edit reached the file"
  uci set headquarter-agent.agent.read_only=1 && uci commit headquarter-agent
  apply hosts.entries "$host" | grep -q "read_only" || fail "a Read Only device ran a change"
  uci delete headquarter-agent.agent.read_only && uci commit headquarter-agent
  echo "changes applied through uci"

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

# Installed from a file as the guide and the updater do it, then a newer version in the feed.
docker run --rm --network none -v "$package:/tmp/agent.apk:ro" -v "$feed:/tmp/feed:ro" \
  -e "NEWER=$version" "$image" sh -euc '
    mkdir -p /var/lock /var/run
    rm -f /etc/apk/repositories.d/*
    apk add --allow-untrusted --no-network /tmp/agent.apk > /dev/null 2>&1
    apk add --allow-untrusted --no-network headquarter-agent > /dev/null 2>&1
    echo /tmp/feed/packages.adb > /etc/apk/repositories.d/check.list
    apk update --allow-untrusted > /dev/null
    apk upgrade --allow-untrusted > /dev/null 2>&1
    apk list --installed 2> /dev/null | grep -q "^headquarter-agent-$NEWER-r1 " ||
      { echo "FAIL: apk upgrade did not take $NEWER from the feed" >&2; exit 1; }
    echo "apk upgrade takes a newer release from the feed"'

# WireGuard peers through the real kernel: the container shares the host's network namespace.
if [[ $(id -u) -eq 0 ]] && command -v wg > /dev/null && ip link add hq-check0 type wireguard 2> /dev/null; then
  trap 'ip link del hq-check0 2> /dev/null || true; rm -rf -- "$feed"' EXIT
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
