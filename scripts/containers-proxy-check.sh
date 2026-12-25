#!/usr/bin/env bash
# Runs the container proxy the agent ships (apps/agent/containers-proxy) against this machine's
# Docker: the list and the logs of a container work, and the requests that hand out its files or
# environment answer 403. Needs Docker with Compose, curl and sudo (or root).
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../apps/agent/containers-proxy"
export COMPOSE_PROJECT_NAME=headquarter-proxy-check
SOCKET_DIR=$(mktemp -d)
AGENT_GID=$(id -g)
ENGINE_GID=$(stat -c %g /var/run/docker.sock)
export SOCKET_DIR AGENT_GID ENGINE_GID
as_root() { if [[ $EUID == 0 ]]; then "$@"; else sudo "$@"; fi; }
as_root chown "99:$AGENT_GID" "$SOCKET_DIR"
as_root chmod 750 "$SOCKET_DIR"

probe=headquarter-proxy-probe
cleanup() {
  docker compose down -v >/dev/null 2>&1 || true
  docker rm -f "$probe" >/dev/null 2>&1 || true
  as_root rm -rf -- "$SOCKET_DIR"
}
trap cleanup EXIT

docker run -d --name "$probe" busybox sh -c 'echo probe line; sleep 300' >/dev/null
docker compose up -d
socket=$SOCKET_DIR/docker.sock
for _ in $(seq 50); do [[ -S $socket ]] && break; sleep 0.2; done
[[ "$(stat -c '%a %g' "$socket")" == "660 $AGENT_GID" ]] ||
  { echo "the socket is not for the agent's group alone" >&2; exit 1; }

# Prints the status of one request.
status() {
  curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --unix-socket "$socket" "${@:2}" "http://localhost$1"
}
expect() {
  local want=$1 got
  shift
  got=$(status "$@")
  [[ "$got" == "$want" ]] || { echo "$* answered $got, not $want" >&2; exit 1; }
}

expect 200 /version
expect 200 '/containers/json?all=1'
id=$(docker inspect -f '{{.Id}}' "$probe")
expect 200 "/containers/$id/logs?stdout=1&timestamps=1"
curl -sS --max-time 10 --unix-socket "$socket" "http://localhost/containers/$id/logs?stdout=1" |
  grep -a -q 'probe line' || { echo "the logs hold no line" >&2; exit 1; }

expect 403 "/containers/$id/json"
expect 403 "/containers/$id/archive?path=/etc"
expect 403 "/containers/$id/export"
expect 403 "/containers/$id/attach/ws?logs=1"
expect 403 "/v1.45/containers/$id/json"
expect 403 "/containers/$id/logs/../json" --path-as-is
expect 403 /info
expect 403 /containers/create -X POST
expect 403 /version -X POST
echo "Container proxy check passed"
