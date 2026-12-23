#!/bin/sh
# Removes the agent. Its config and this Mac's identity stay unless --purge is given.
#
#   sudo /opt/headquarter-agent/bin/uninstall.sh [--purge]
set -eu
[ "$(id -u)" -eq 0 ] || {
  echo "Run this with sudo" >&2
  exit 1
}
for label in com.host39.headquarter.agent com.host39.headquarter.agent.update; do
  launchctl bootout "system/$label" 2> /dev/null || true
  rm -f "/Library/LaunchDaemons/$label.plist"
done
rm -rf /opt/headquarter-agent
pkgutil --forget com.host39.headquarter.agent > /dev/null 2>&1 || true
if [ "${1-}" = --purge ]; then
  rm -rf /etc/headquarter-agent /var/db/headquarter-agent /var/db/headquarter-agent-update
  rm -rf /var/log/headquarter-agent /var/log/headquarter-agent-update.log
  dscl . -delete /Users/_headquarter-agent 2> /dev/null || true
  dscl . -delete /Groups/_headquarter-agent 2> /dev/null || true
fi
