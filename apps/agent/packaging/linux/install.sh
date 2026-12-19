#!/bin/sh
# Installs the agent from this release tarball on a Linux system with systemd (#13, ADR-012):
# the binary in /usr/local/bin, the unit, user and directory entries under /usr/local/lib.
# `./install.sh --uninstall` removes them again and keeps the config and the device identity.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
units=/usr/local/lib/systemd/system
[ "$(id -u)" -eq 0 ] || {
  echo "Run as root" >&2
  exit 1
}
[ -d /run/systemd/system ] || {
  echo "systemd is not running; start $here/headquarter-agent by other means" >&2
  exit 1
}

if [ "${1-}" = --uninstall ]; then
  systemctl disable --now headquarter-agent.service 2>/dev/null || true
  rm -f /usr/local/bin/headquarter-agent "$units/headquarter-agent.service" \
    /usr/local/lib/sysusers.d/headquarter-agent.conf /usr/local/lib/tmpfiles.d/headquarter-agent.conf
  systemctl daemon-reload
  echo "Removed. /etc/headquarter-agent and /var/lib/headquarter-agent are kept."
  exit 0
fi

install -D -m 0755 "$here/headquarter-agent" /usr/local/bin/headquarter-agent
install -D -m 0644 "$here/sysusers.conf" /usr/local/lib/sysusers.d/headquarter-agent.conf
install -D -m 0644 "$here/tmpfiles.conf" /usr/local/lib/tmpfiles.d/headquarter-agent.conf
install -d -m 0755 "$units"
sed 's|^ExecStart=/usr/bin/|ExecStart=/usr/local/bin/|' "$here/headquarter-agent.service" \
  > "$units/headquarter-agent.service"
chmod 0644 "$units/headquarter-agent.service"
systemd-sysusers headquarter-agent.conf
systemd-tmpfiles --create headquarter-agent.conf
systemctl daemon-reload
systemctl try-restart headquarter-agent.service
if [ ! -e /var/lib/headquarter-agent/state.json ]; then
  echo "Next: write /etc/headquarter-agent/config.json (see config.example.json), enroll and enable:"
  echo "  sudo -u headquarter-agent headquarter-agent enroll < token"
  echo "  sudo systemctl enable --now headquarter-agent"
fi
