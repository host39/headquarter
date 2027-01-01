#!/bin/sh
# Exercise the isolated Compose service with synthetic data and throwaway credentials.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
fixture=$(mktemp -d "${TMPDIR:-/tmp}/hq-firewall-cache.XXXXXXXX")
project=$(basename "$fixture" | tr '[:upper:].' '[:lower:]-')
compose() {
    docker compose -p "$project" -f "$fixture/compose.yaml" \
        -f "$fixture/firewall-cache.compose.yaml" "$@"
}
cleanup() {
    compose down --volumes >/dev/null 2>&1 || :
    rm -rf -- "$fixture"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

cp "$root/deploy/compose.yaml" "$root/deploy/firewall-cache.compose.yaml" "$fixture/"
cp -R "$root/deploy/firewall-cache" "$fixture/"
# A rootless Docker daemon can be a different host user. Only these disposable
# fixtures need to be readable by the daemon and non-root container user.
chmod 755 "$fixture" "$fixture/firewall-cache"
chmod 644 "$fixture"/firewall-cache/*
export DB_PASSWORD=fixture-only
export FIREWALL_VALKEY_ACL_FILE="$fixture/users.acl"
export FIREWALL_VALKEY_PASSWORD_FILE="$fixture/password"
printf 'DB_PASSWORD=%s\n' "$DB_PASSWORD" >"$fixture/.env"
openssl rand -hex 32 >"$FIREWALL_VALKEY_PASSWORD_FILE"
password=$(cat "$FIREWALL_VALKEY_PASSWORD_FILE")
digest=$(printf '%s' "$password" | sha256sum | cut -d ' ' -f 1)
unset password
{
    printf '%s\n' 'user default off resetpass resetkeys resetchannels -@all'
    printf '%s\n' "user headquarter on #$digest ~hq:firewall:* resetchannels -@all +config|get +info +get +psetex +unlink +ping"
} >"$FIREWALL_VALKEY_ACL_FILE"
unset digest
chmod 444 "$FIREWALL_VALKEY_ACL_FILE" "$FIREWALL_VALKEY_PASSWORD_FILE"

compose config --quiet
compose up -d --wait --wait-timeout 45 firewall-cache
probe() {
    compose exec -T firewall-cache /bin/sh /etc/valkey/verify-volatile.sh
}
probe

compose exec -T firewall-cache /bin/sh -eu <<'CONTAINER'
VALKEYCLI_AUTH=$(cat /run/secrets/firewall_valkey_password)
export VALKEYCLI_AUTH
cache() {
    valkey-cli --user headquarter --raw "$@"
}
deny() {
    case $(cache "$@") in
        NOPERM*) ;;
        *) printf '%s\n' 'A forbidden Valkey command was accepted.' >&2; exit 1 ;;
    esac
}
deny CONFIG SET appendonly yes
deny SAVE
deny SET hq:firewall:fixture naked
deny PSETEX other:fixture 500 arbitrary
[ "$(cache PSETEX hq:firewall:fixture 1200 synthetic)" = OK ]
[ "$(cache GET hq:firewall:fixture)" = synthetic ]
sleep 2
[ -z "$(cache GET hq:firewall:fixture)" ]
[ "$(cache PSETEX hq:firewall:restart 60000 synthetic)" = OK ]
[ -z "$(ls -A /data)" ]
CONTAINER

if compose logs --no-color firewall-cache | grep -Eq 'hq:firewall:|synthetic'; then
    printf '%s\n' 'The Valkey log contains cache test data.' >&2
    exit 1
fi

compose restart firewall-cache
compose up -d --wait --wait-timeout 45 firewall-cache
probe
compose exec -T firewall-cache /bin/sh -eu <<'CONTAINER'
VALKEYCLI_AUTH=$(cat /run/secrets/firewall_valkey_password)
export VALKEYCLI_AUTH
[ -z "$(valkey-cli --user headquarter --raw GET hq:firewall:restart)" ]
CONTAINER

# An unsafe startup configuration runs only in the isolated test container.
# Its readiness check must reject it even while the server is accepting commands.
for mode in snapshot aof; do
    case "$mode" in
        snapshot) sed 's/^save ""/save 900 1/' "$root/deploy/firewall-cache/valkey.conf" ;;
        aof) sed 's/^appendonly no/appendonly yes/' "$root/deploy/firewall-cache/valkey.conf" ;;
    esac >"$fixture/firewall-cache/valkey.conf"
    compose rm -fs firewall-cache
    compose up -d firewall-cache
    attempts=0
    until compose exec -T firewall-cache /bin/sh -eu -c '
        VALKEYCLI_AUTH=$(cat /run/secrets/firewall_valkey_password)
        export VALKEYCLI_AUTH
        [ "$(valkey-cli --user headquarter --raw PING)" = PONG ]
    ' >/dev/null 2>&1; do
        attempts=$((attempts + 1))
        if [ "$attempts" -ge 10 ]; then
            printf '%s\n' 'Unsafe test server never became reachable.' >&2
            exit 1
        fi
        sleep 1
    done
    if probe; then
        printf '%s\n' "Readiness accepted the unsafe $mode configuration." >&2
        exit 1
    fi
done

printf '%s\n' 'Valkey profile passed readiness, ACL, TTL, restart, and persistence refusal checks.'
