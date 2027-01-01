#!/usr/bin/env bash
# Fails when an agent release binary grows past its target's size budget (#29). The budgets are
# stripped bytes, a margin over the size measured when each was set; raise one only on purpose,
# in the pull request that needs it, and say why. xz size is shown for flash on routers.
#
#   scripts/agent-size.sh <target> <binary>
set -euo pipefail

target=${1-}
binary=${2-}
case "$target" in
  # Raised for #31 (signed updates): minisign-verify brings its own Ed25519, BLAKE2b and SLH-DSA,
  # plus the updater; +120 to +190 KiB stripped, +50 to +75 KiB xz. Raised again for #36 (log
  # sources: journal, logread, container logs, files, the log buffer): +74 to +112 KiB stripped,
  # +30 KiB xz over main on 2026-12-19. About 5% over the new sizes.
  # The 64-bit Linux binaries ship opt-in Palladium status, policy and Activity in the
  # same packages for standalone use and ZTNET (#208). Compared with the feature-off
  # builds, x86_64 adds 214 KiB stripped (77 KiB xz), and aarch64 adds 171 KiB (71 KiB xz).
  # Full Policy reads add 36.6 KiB on x86_64 and 26.1 KiB on aarch64 for the
  # scoped confirmed export and rule validation. Keep the prior margin, rounded to 5 KiB.
  # Live rule preview (#209) adds 22.3 KiB on x86_64 and 17.0 KiB on aarch64
  # for the typed poll and scoped validation. Preserve the margin rounded to 5 KiB.
  x86_64-unknown-linux-musl) budget_kib=2660 ;;
  aarch64-unknown-linux-musl) budget_kib=2125 ;;
  armv7-unknown-linux-musleabihf) budget_kib=1605 ;; # 1528 KiB
  mipsel-unknown-linux-musl) budget_kib=2410 ;; # 2296 KiB
  mips-unknown-linux-musl) budget_kib=2410 ;; # 2294 KiB
  # The Android library (#89): no static libc and no Linux collectors, plus the JNI entry point.
  aarch64-linux-android) budget_kib=2280 ;; # 2170 KiB on 2026-12-19 (#89)
  armv7-linux-androideabi) budget_kib=1360 ;; # 1295 KiB
  x86_64-linux-android) budget_kib=2760 ;; # 2629 KiB
  # The Windows programs (#93): the C runtime inside, no log sources.
  x86_64-pc-windows-msvc) budget_kib=1895 ;; # 1803 KiB on 2026-12-23 (#93)
  aarch64-pc-windows-msvc) budget_kib=1695 ;; # 1613 KiB
  # The macOS programs (#91).
  x86_64-apple-darwin) budget_kib=1925 ;; # 1833 KiB on 2026-12-23 (#91)
  aarch64-apple-darwin) budget_kib=1515 ;; # 1439 KiB
  *)
    echo "Usage: $0 <target> <binary>; no budget for target '$target'" >&2
    exit 2
    ;;
esac
if [[ ! -f "$binary" ]]; then
  echo "No binary at '$binary'" >&2
  exit 2
fi

size=$(wc -c < "$binary" | tr -d " ")
compressed=$(xz -9e -c "$binary" | wc -c)
budget=$((budget_kib * 1024))
row="| \`$target\` | $((size / 1024)) KiB | $((compressed / 1024)) KiB | $budget_kib KiB |"
echo "$row"
openssl dgst -sha256 "$binary"
if [[ -n "${GITHUB_STEP_SUMMARY-}" ]]; then
  printf '| Target | Stripped | xz -9e | Budget |\n| --- | --- | --- | --- |\n%s\n' "$row" >> "$GITHUB_STEP_SUMMARY"
fi
if ((size > budget)); then
  echo "The agent for $target is $size bytes, over its budget of $budget bytes ($budget_kib KiB)." >&2
  exit 1
fi
