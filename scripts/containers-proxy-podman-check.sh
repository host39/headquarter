#!/usr/bin/env bash
# Runs the container proxy the agent ships for Podman (the Quadlet unit in
# apps/agent/containers-proxy) as README.md says, once for rootful Podman and once for a rootless
# user: the agent lists the containers of both with their health, and the requests that hand out
# files or environment answer 403. The user timer also exports a failed Quadlet after its
# container exits.
#
#   sudo scripts/containers-proxy-podman-check.sh <headquarter-agent binary>
#
# Needs a running systemd, Podman 4.9 or later, curl, jq and root. It makes and removes a user and
# units of its own. Meant for CI runners and throwaway machines.
set -euo pipefail

agent=$(realpath "${1:?Usage: $0 <headquarter-agent binary>}")
cd "$(dirname "${BASH_SOURCE[0]}")/../apps/agent/containers-proxy"
user=hq-proxy-check
group=headquarter-agent
unit=headquarter-containers
quadlets=/etc/containers/systemd
sockets=/var/lib/headquarter-containers
snapshots=/var/lib/headquarter-agent-user-services
busybox=docker.io/library/busybox:1.37
[[ ! -e $quadlets/$unit && ! -e $sockets && ! -e $snapshots ]] ||
  { echo "The proxy or user service exporter is configured here" >&2; exit 2; }

# Dependabot updates the image in the compose file only.
image=$(sed -n 's/^ *image: *//p' compose.yaml)
grep -qx "Image=docker.io/library/$image" $unit.container ||
  { echo "$unit.container and compose.yaml name different images" >&2; exit 1; }

# With an environment of its own: the caller's may name folders the user cannot read.
as_user() {
  (cd / && runuser -u $user -- \
    env -i PATH="$PATH" HOME=/home/$user XDG_RUNTIME_DIR="/run/user/$uid" "$@")
}
as_root() { "$@"; }
work=$(mktemp -d)
made_group=
made_snapshots=
cleanup() {
  local result=$?
  if ((result)); then
    journalctl --no-pager -n 60 -o short-precise _SYSTEMD_UNIT=$unit.service + UNIT=$unit.service \
      + _SYSTEMD_USER_UNIT=$unit.service + USER_UNIT=$unit.service >&2 || true
    journalctl --no-pager -n 40 -o short-precise _SYSTEMD_USER_UNIT=headquarter-agent-user-services.service \
      + _SYSTEMD_USER_UNIT=hq-export-down.service >&2 || true
  fi
  systemctl stop $unit >/dev/null 2>&1 || true
  podman rm -f -t 0 hq-probe-0 >/dev/null 2>&1 || true
  rm -rf -- "$quadlets/$unit" "$sockets" "$work"
  systemctl daemon-reload
  if [[ -n "${uid-}" ]]; then
    rm -rf -- "${quadlets:?}/users/$uid"
    loginctl disable-linger $user || true
    systemctl stop "user@$uid" || true
    userdel -r $user >/dev/null 2>&1 || true
  fi
  if [[ -n "$made_snapshots" ]]; then rm -rf -- "$snapshots"; fi
  if [[ -n "$made_group" ]]; then groupdel $group || true; fi
}
trap cleanup EXIT

getent group $group >/dev/null || { groupadd --system $group; made_group=1; }
useradd --create-home --shell /bin/bash $user
uid=$(id -u $user)
loginctl enable-linger $user
for _ in $(seq 50); do [[ -S /run/user/$uid/bus ]] && break; sleep 0.2; done
# GitHub's runners name the runner's own folders in /etc/environment, which every user gets.
as_user systemctl --user set-environment HOME=/home/$user \
  XDG_CONFIG_HOME=/home/$user/.config XDG_DATA_HOME=/home/$user/.local/share \
  XDG_RUNTIME_DIR="/run/user/$uid"

expect() {
  local want=$1 got
  shift
  got=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --unix-socket "$socket" "${@:2}" "http://localhost$1")
  [[ "$got" == "$want" ]] || { echo "$socket: $* answered $got, not $want" >&2; exit 1; }
}

# check <uid> <as_root|as_user> <quadlet folder> <systemctl arguments>
check() {
  local id=$1 run=$2 folder=$3
  shift 3
  install -d "$folder/$unit"
  install -m 644 haproxy.cfg $unit.container "$folder/$unit/"
  install -d -o "$id" -g $group -m 2750 "$sockets/$id"
  "$run" systemctl "$@" daemon-reload
  "$run" systemctl "$@" enable --now podman.socket
  "$run" podman run -d --name "hq-probe-$id" --label headquarter.app=probe --env SECRET=hunter2 \
    --network none --health-cmd true --health-interval 2s $busybox sh -c 'echo probe line; sleep 300' >/dev/null
  "$run" podman healthcheck run "hq-probe-$id"
  "$run" systemctl "$@" start $unit
  socket=$sockets/$id/engine.sock
  for _ in $(seq 50); do [[ -S $socket ]] && break; sleep 0.2; done
  [[ "$(stat -c '%a %u %G' "$socket")" == "660 $id $group" ]] ||
    { echo "$socket is not for the agent's group alone" >&2; exit 1; }

  local container
  container=$("$run" podman inspect -f '{{.Id}}' "hq-probe-$id")
  expect 200 /version
  expect 200 '/containers/json?all=1'
  expect 200 '/v5.0.0/libpod/containers/json?all=1'
  expect 200 "/containers/$container/logs?stdout=1&timestamps=1"
  expect 403 "/containers/$container/json"
  expect 403 "/v5.0.0/libpod/containers/$container/json"
  expect 403 "/v5.0.0/libpod/containers/json/../$container/json" --path-as-is
  expect 403 "/containers/$container/archive?path=/etc"
  expect 403 /v5.0.0/libpod/secrets/json
  expect 403 /v5.0.0/libpod/info
  expect 403 /v5.0.0/libpod/containers/json -X POST
  expect 403 /containers/create -X POST

  # The engine's socket is a new one after a restart; the proxy finds it.
  local started
  started=$("$run" podman inspect -f '{{.State.StartedAt}}' "$unit-$id")
  "$run" systemctl "$@" restart podman.socket
  sleep 1
  [[ "$("$run" podman inspect -f '{{.State.StartedAt}}' "$unit-$id")" == "$started" ]] ||
    { echo "restarting podman.socket restarted the proxy" >&2; exit 1; }
  expect 200 /version
}

check 0 as_root $quadlets --system
check "$uid" as_user "$quadlets/users/$uid" --user

# What the agent makes of both, as a user with its group alone.
printf '{"hub": "127.0.0.1:9", "state": "%s/state", "containers": ["%s", "%s"]}\n' \
  "$work" "$sockets/0/engine.sock" "$sockets/$uid/engine.sock" >"$work/config.json"
install -m 755 "$agent" "$work/agent"
chmod 755 "$work"
setpriv --reuid=65534 --regid=$group --clear-groups "$work/agent" --config "$work/config.json" sample |
  jq '.values["containers.list"]' | tee "$work/list.json"
for id in 0 "$uid"; do
  jq -e --arg name "hq-probe-$id" 'any(.[]; .engine == "podman" and .name == $name and
    .state == "running" and .health == "healthy" and .restarts == "0" and .app == "probe")' \
    "$work/list.json" >/dev/null || { echo "hq-probe-$id is not reported" >&2; exit 1; }
done

# Exercise the user timer against a real failed Quadlet and a successful user service.
install -d -o root -g $group -m 0751 "$snapshots"
made_snapshots=1
install -d -o "$uid" -g $group -m 2710 "$snapshots/$uid"
user_units=/home/$user/.config/systemd/user
as_user install -d "$user_units"
probe=/home/$user/hq-export-probe
as_user install -d -m 0700 "$probe"
sed "s|^ExecStart=.*|ExecStart=$work/agent user-services|" \
  ../packaging/linux/headquarter-agent-user-services.service |
  as_user tee "$user_units/headquarter-agent-user-services.service" >/dev/null
as_user tee "$user_units/headquarter-agent-user-services.timer" \
  < ../packaging/linux/headquarter-agent-user-services.timer >/dev/null
cat <<UNIT | as_user tee "$user_units/hq-export-ok.service" >/dev/null
[Service]
Type=oneshot
ExecStart=/usr/bin/true
RemainAfterExit=yes
UNIT
cat >"$quadlets/users/$uid/hq-export-down.container" <<UNIT
[Container]
Image=$busybox
ContainerName=hq-export-down
Network=none
Volume=$probe:/probe
Exec=/bin/sh -c "echo started > /probe/ran; exit 42"

[Service]
TimeoutStartSec=10s
UNIT
as_user systemctl --user daemon-reload
as_user systemctl --user start hq-export-ok.service
as_user systemctl --user start hq-export-down.service || true
for _ in $(seq 50); do
  as_user systemctl --user is-failed --quiet hq-export-down.service && break
  sleep 0.2
done
as_user systemctl --user is-failed --quiet hq-export-down.service
as_user grep -qx started "$probe/ran"
exists=0
as_user podman container exists hq-export-down || exists=$?
[[ "$exists" == 1 ]] || { echo "Checking for the removed Quadlet container returned $exists" >&2; exit 1; }
as_user systemctl --user start headquarter-agent-user-services.timer
snapshot=$snapshots/$uid/services.json
for _ in $(seq 100); do [[ -f $snapshot ]] && break; sleep 0.2; done
[[ "$(stat -c '%a %u %G' "$snapshot")" == "640 $uid $group" ]]
if setpriv --reuid=65534 --regid=$group --clear-groups test -w "$snapshot"; then exit 1; fi
if setpriv --reuid=65534 --regid=$group --clear-groups test -x "/run/user/$uid"; then exit 1; fi
setpriv --reuid=65534 --regid=$group --clear-groups "$work/agent" --config "$work/config.json" sample |
  jq -e --arg manager "user:$uid" '
    .values["services.list"] |
    any(.[]; .name == "hq-export-down" and .state == "failed" and .manager == $manager) and
    any(.[]; .state == "observed" and .manager == $manager) and
    all(.[]; .name != "hq-export-ok")
  '
echo "Podman container proxy and user service export checks passed"
