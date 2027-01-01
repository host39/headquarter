#!/bin/sh
# A read-only readiness probe for the isolated firewall cache service.
set -eu

fail() {
    printf '%s\n' 'Firewall cache did not pass the volatile configuration check.' >&2
    exit 1
}

VALKEYCLI_AUTH=$(cat /run/secrets/firewall_valkey_password 2>/dev/null) || fail
[ -n "$VALKEYCLI_AUTH" ] || fail
export VALKEYCLI_AUTH

probe() {
    valkey-cli -h 127.0.0.1 -p 6379 --user headquarter --raw "$@" 2>/dev/null
}

# Preserve a final empty value when CONFIG GET returns the disabled "save" setting last.
settings=$(
    probe CONFIG GET save appendonly cluster-enabled maxmemory maxmemory-policy \
        maxmemory-clients loglevel acllog-max-len protected-mode \
        enable-protected-configs enable-debug-command enable-module-command \
        crash-log-enabled crash-memcheck-enabled syslog-enabled \
        commandlog-execution-slower-than commandlog-slow-execution-max-len \
        commandlog-request-larger-than commandlog-large-request-max-len \
        commandlog-reply-larger-than commandlog-large-reply-max-len || exit 1
    printf .
) || fail

printf '%s' "${settings%.}" | awk '
    NR % 2 { key = $0; next }
    key in value { exit 1 }
    { value[key] = $0; count++ }
    END {
        if (NR % 2 || count != 21 ||
            !("save" in value) || value["save"] != "" ||
            value["appendonly"] != "no" || value["cluster-enabled"] != "no" ||
            value["maxmemory"] !~ /^[0-9]+$/ ||
            value["maxmemory"] <= 0 || value["maxmemory"] > 67108864 ||
            value["maxmemory-policy"] != "allkeys-lru" ||
            value["maxmemory-clients"] !~ /^[0-9]+$/ ||
            value["maxmemory-clients"] <= 0 || value["maxmemory-clients"] > 4194304 ||
            value["loglevel"] != "warning" || value["acllog-max-len"] != "0" ||
            value["protected-mode"] != "yes" ||
            value["enable-protected-configs"] != "no" ||
            value["enable-debug-command"] != "no" || value["enable-module-command"] != "no" ||
            value["crash-log-enabled"] != "no" || value["crash-memcheck-enabled"] != "no" ||
            value["syslog-enabled"] != "no" ||
            value["commandlog-execution-slower-than"] != "-1" ||
            value["commandlog-slow-execution-max-len"] != "0" ||
            value["commandlog-request-larger-than"] != "-1" ||
            value["commandlog-large-request-max-len"] != "0" ||
            value["commandlog-reply-larger-than"] != "-1" ||
            value["commandlog-large-reply-max-len"] != "0") exit 1
    }
' || fail

status=$(probe INFO server persistence replication) || fail
printf '%s\n' "$status" | awk -F: '
    { sub(/\r$/, "", $0) }
    NF == 2 { value[$1] = $2 }
    END {
        if (value["valkey_version"] == "" ||
            value["loading"] != "0" || value["rdb_saves"] != "0" ||
            value["rdb_bgsave_in_progress"] != "0" || value["aof_enabled"] != "0" ||
            value["aof_rewrites"] != "0" || value["role"] != "master" ||
            value["connected_slaves"] != "0") exit 1
    }
' || fail
