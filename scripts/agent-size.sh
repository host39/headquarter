#!/usr/bin/env bash
# Fails when an agent release binary grows past its target's size budget (#29). The budgets are
# stripped bytes, about 10% over the size measured when each was set; raise one only on purpose,
# in the pull request that needs it, and say why. xz size is shown for flash on routers.
#
#   scripts/agent-size.sh <target> <binary>
set -euo pipefail

target=${1-}
binary=${2-}
case "$target" in
  x86_64-unknown-linux-musl) budget_kib=2100 ;; # 1891 KiB on 2026-12-19
  aarch64-unknown-linux-musl) budget_kib=1650 ;; # 1501 KiB
  armv7-unknown-linux-musleabihf) budget_kib=1300 ;; # 1179 KiB
  mipsel-unknown-linux-musl) budget_kib=2000 ;; # 1802 KiB
  mips-unknown-linux-musl) budget_kib=2000 ;; # 1801 KiB
  *)
    echo "Usage: $0 <target> <binary>; no budget for target '$target'" >&2
    exit 2
    ;;
esac
if [[ ! -f "$binary" ]]; then
  echo "No binary at '$binary'" >&2
  exit 2
fi

size=$(stat -c %s "$binary")
compressed=$(xz -9e -c "$binary" | wc -c)
budget=$((budget_kib * 1024))
row="| \`$target\` | $((size / 1024)) KiB | $((compressed / 1024)) KiB | $budget_kib KiB |"
echo "$row"
if [[ -n "${GITHUB_STEP_SUMMARY-}" ]]; then
  printf '| Target | Stripped | xz -9e | Budget |\n| --- | --- | --- | --- |\n%s\n' "$row" >> "$GITHUB_STEP_SUMMARY"
fi
if ((size > budget)); then
  echo "The agent for $target is $size bytes, over its budget of $budget bytes ($budget_kib KiB)." >&2
  exit 1
fi
