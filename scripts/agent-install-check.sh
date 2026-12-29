#!/usr/bin/env bash
# Installs the agent on this machine both ways and checks it (#13). The .deb: the user and
# directories exist, the unit passes `systemd-analyze verify`, its exposure rating stays at or
# below the budget, and the collectors read the same fields inside the unit's sandbox as outside
# it, so no hardening setting silently hides a value; then it is purged. The tarball's
# install.sh: the same files under /usr/local, then `--uninstall`.
#
#   sudo scripts/agent-install-check.sh <deb>
#
# Needs a running systemd, jq, and root. Meant for CI runners and throwaway machines.
set -euo pipefail

deb=$(realpath "${1-}")
[[ -f "$deb" ]] || {
  echo "Usage: $0 <deb>" >&2
  exit 2
}
[[ -d /run/systemd/system ]] || {
  echo "systemd is not running" >&2
  exit 2
}
# Highest `systemd-analyze security` exposure accepted (0 safest, 10 unprotected); 1.4 on
# 2026-12-19 with systemd 255.
budget=2.0
unit=headquarter-agent.service
dropin=/run/systemd/system/$unit.d
inside=/run/headquarter-agent-sample.json
outside=$(mktemp)
tarball=$(mktemp -d)
cleanup() {
  rm -rf -- "$dropin" "$inside" "$outside" "$tarball"
  systemctl daemon-reload
  dpkg --purge headquarter-agent >/dev/null || true
}
trap cleanup EXIT

dpkg -i "$deb"
id headquarter-agent
[[ "$(stat -c '%a %U %G' /var/lib/headquarter-agent)" == "700 headquarter-agent headquarter-agent" ]]
[[ "$(stat -c '%a %U %G' /etc/headquarter-agent)" == "750 root headquarter-agent" ]]
printf '{"hub": "127.0.0.1:9"}\n' | install -m 0640 -g headquarter-agent /dev/stdin \
  /etc/headquarter-agent/config.json
[[ "$(sudo -u headquarter-agent headquarter-agent status)" == "Not enrolled" ]]
# Not enrolled, so the unit's condition keeps it from starting.
systemctl start "$unit"
if systemctl is-active --quiet "$unit"; then exit 1; fi

systemd-analyze verify "$unit" headquarter-agent-update.service headquarter-agent-update.path \
  headquarter-agent-smart.service headquarter-agent-smart.timer
# The disk health check (#167) is the owner's to turn on.
if systemctl is-enabled --quiet headquarter-agent-smart.timer; then exit 1; fi
# The user exporter is installed for opt-in only.
grep -qx 'ExecStart=/usr/bin/headquarter-agent user-services' \
  /usr/lib/systemd/user/headquarter-agent-user-services.service
test -f /usr/lib/systemd/user/headquarter-agent-user-services.timer
if systemctl --global is-enabled --quiet headquarter-agent-user-services.timer; then exit 1; fi
# The updater (#31) waits for a request; without one it does not run.
systemctl is-enabled --quiet headquarter-agent-update.path
systemctl is-active --quiet headquarter-agent-update.path
if systemctl is-active --quiet headquarter-agent-update.service; then exit 1; fi
exposure=$(systemd-analyze security "$unit" | sed -n 's/.*exposure level for .*: \([0-9.]*\).*/\1/p')
echo "Exposure $exposure (budget $budget)"
awk -v value="$exposure" -v budget="$budget" 'BEGIN { exit !(value != "" && value <= budget) }'

# The same sample inside the unit's sandbox and outside it, as the agent's user.
mkdir -p "$dropin"
cat > "$dropin/sample.conf" <<CONF
[Unit]
ConditionPathExists=
[Service]
Type=oneshot
Restart=no
ExecStart=
ExecStart=/usr/bin/headquarter-agent sample
StandardOutput=truncate:$inside
# Warnings (an engine socket the agent may not open) stay out of the JSON.
StandardError=journal
CONF
systemctl daemon-reload
systemctl start "$unit"
sudo -u headquarter-agent headquarter-agent sample > "$outside"
shape='{unavailable, fields: (.values | keys), disks: (.values["health.disk"] // {} | keys)}'
if ! diff <(jq -S "$shape" "$outside") <(jq -S "$shape" "$inside"); then
  echo "The sandbox changes what the collectors read (left outside, right inside)" >&2
  exit 1
fi
jq -S "$shape" "$inside"
rm -rf -- "$dropin"
dpkg --purge headquarter-agent
[[ ! -e /usr/bin/headquarter-agent && ! -e /var/lib/headquarter-agent ]]

# The tarball's layout, as scripts/agent-release.sh assembles it, with the binary from the .deb.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
packaging="$ROOT/apps/agent/packaging/linux"
dpkg-deb --fsys-tarfile "$deb" | tar -xO ./usr/bin/headquarter-agent > "$tarball/headquarter-agent"
chmod 0755 "$tarball/headquarter-agent"
cp "$packaging/install.sh" "$packaging/headquarter-agent.service" \
  "$packaging/headquarter-agent-update.service" "$packaging/headquarter-agent-update.path" \
  "$packaging/headquarter-agent-smart.service" "$packaging/headquarter-agent-smart.timer" \
  "$packaging/headquarter-agent-user-services.service" "$packaging/headquarter-agent-user-services.timer" \
  "$packaging/sysusers.conf" "$packaging/tmpfiles.conf" "$tarball/"
"$tarball/install.sh"
[[ "$(stat -c '%a %U %G' /var/lib/headquarter-agent)" == "700 headquarter-agent headquarter-agent" ]]
grep -qx 'ExecStart=/usr/local/bin/headquarter-agent run' \
  /usr/local/lib/systemd/system/headquarter-agent.service
grep -qx 'ExecStart=/usr/local/bin/headquarter-agent update-apply' \
  /usr/local/lib/systemd/system/headquarter-agent-update.service
grep -qx 'ExecStart=/usr/local/bin/headquarter-agent user-services' \
  /usr/local/lib/systemd/user/headquarter-agent-user-services.service
test -f /usr/local/lib/systemd/user/headquarter-agent-user-services.timer
systemctl is-enabled --quiet headquarter-agent-update.path
systemd-analyze verify "$unit" headquarter-agent-update.service headquarter-agent-update.path \
  headquarter-agent-smart.service headquarter-agent-smart.timer
"$tarball/install.sh" --uninstall
[[ ! -e /usr/local/bin/headquarter-agent && ! -e /usr/local/lib/systemd/system/$unit ]]
[[ ! -e /usr/local/lib/systemd/system/headquarter-agent-update.path ]]
[[ ! -e /usr/local/lib/systemd/system/headquarter-agent-smart.timer ]]
[[ ! -e /usr/local/lib/systemd/user/headquarter-agent-user-services.service ]]
[[ ! -e /usr/local/lib/systemd/user/headquarter-agent-user-services.timer ]]
rm -rf /etc/headquarter-agent /var/lib/headquarter-agent
echo "Install check passed"
