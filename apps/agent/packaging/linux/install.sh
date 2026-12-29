#!/bin/sh
# Installs the agent from this release tarball on a Linux system with systemd (#13, ADR-012):
# the binary in /usr/local/bin, the units (the agent, its updater, #31, and the disk health check, #167), user and directory
# entries under /usr/local/lib.
# `./install.sh --uninstall` removes them again and keeps the config and the device identity.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
units=/usr/local/lib/systemd/system
user_units=/usr/local/lib/systemd/user
[ "$(id -u)" -eq 0 ] || {
  echo "Run as root" >&2
  exit 1
}
[ -d /run/systemd/system ] || {
  echo "systemd is not running; start $here/headquarter-agent by other means" >&2
  exit 1
}

if [ "${1-}" = --uninstall ]; then
  systemctl disable --now headquarter-agent.service headquarter-agent-update.path \
    headquarter-agent-smart.timer 2>/dev/null || true
  rm -f /usr/local/bin/headquarter-agent "$units/headquarter-agent.service" \
    "$units/headquarter-agent-update.service" "$units/headquarter-agent-update.path" \
    "$units/headquarter-agent-smart.service" "$units/headquarter-agent-smart.timer" \
    "$user_units/headquarter-agent-user-services.service" "$user_units/headquarter-agent-user-services.timer" \
    /usr/local/lib/sysusers.d/headquarter-agent.conf /usr/local/lib/tmpfiles.d/headquarter-agent.conf
  systemctl daemon-reload
  echo "Removed. /etc/headquarter-agent and /var/lib/headquarter-agent are kept."
  exit 0
fi

install -D -m 0755 "$here/headquarter-agent" /usr/local/bin/headquarter-agent
install -D -m 0644 "$here/sysusers.conf" /usr/local/lib/sysusers.d/headquarter-agent.conf
install -D -m 0644 "$here/tmpfiles.conf" /usr/local/lib/tmpfiles.d/headquarter-agent.conf
install -d -m 0755 "$units"
for unit in headquarter-agent.service headquarter-agent-update.service \
  headquarter-agent-smart.service; do
  sed 's|^ExecStart=/usr/bin/|ExecStart=/usr/local/bin/|' "$here/$unit" > "$units/$unit"
  chmod 0644 "$units/$unit"
done
install -m 0644 "$here/headquarter-agent-update.path" "$here/headquarter-agent-smart.timer" "$units/"
if [ -f "$here/headquarter-agent-user-services.service" ] || [ -f "$here/headquarter-agent-user-services.timer" ]; then
  install -d -m 0755 "$user_units"
  sed 's|^ExecStart=/usr/bin/|ExecStart=/usr/local/bin/|' "$here/headquarter-agent-user-services.service" \
    > "$user_units/headquarter-agent-user-services.service"
  chmod 0644 "$user_units/headquarter-agent-user-services.service"
  install -m 0644 "$here/headquarter-agent-user-services.timer" "$user_units/"
fi
systemd-sysusers headquarter-agent.conf
systemd-tmpfiles --create headquarter-agent.conf
systemctl daemon-reload
systemctl enable --now headquarter-agent-update.path
systemctl try-restart headquarter-agent.service
if [ ! -e /var/lib/headquarter-agent/state.json ]; then
  echo "Next: write /etc/headquarter-agent/config.json (see config.example.json), enroll and enable:"
  echo "  sudo -u headquarter-agent headquarter-agent enroll < token"
  echo "  sudo systemctl enable --now headquarter-agent"
fi
