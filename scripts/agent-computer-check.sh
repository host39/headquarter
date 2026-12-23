#!/usr/bin/env bash
# Tries an agent release binary on this Windows computer (#93) or Mac (#91): builds two test agents
# that trust a throwaway release key, the second one version newer, then runs
# scripts/agent-computer-check.py, which installs, enrolls, updates, rolls back and uninstalls. For
# CI runners, in Git Bash with administrator rights or on a Mac with sudo: it changes the computer.
#
#   scripts/agent-computer-check.sh <release binary> <target>
set -euo pipefail

binary=$(realpath "${1:?Usage: $0 <release binary> <target>}")
target=${2:?Usage: $0 <release binary> <target>}
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

case "$target" in
  *-windows-*) suffix=.exe root=() ;;
  *)
    suffix='' root=(sudo --preserve-env=PATH,GITHUB_STEP_SUMMARY)
    # Apple's openssl cannot sign with Ed25519.
    PATH="$(brew --prefix openssl@3)/bin:$PATH"
    ;;
esac

# The key goes into a copy of the source, never into the checkout.
mkdir "$work/source"
git -C "$ROOT" archive HEAD | tar -x -C "$work/source"
cd "$work/source"
openssl genpkey -algorithm ed25519 -out "$work/key.pem"
{
  echo 'untrusted comment: test'
  { printf 'Edhqtest00'; openssl pkey -in "$work/key.pem" -pubout -outform DER | tail -c 32; } |
    base64 | tr -d '\r\n'
  echo
} > packages/protocol/release.pub

# What a computer installs: the program itself on Windows, a package on a Mac.
pack() {
  local version=$1 program=$2 output=$3
  if [[ "$target" == *-windows-* ]]; then
    cp "$program" "$output.exe"
    echo "$output.exe"
  else
    bash "$ROOT/scripts/agent-pkg.sh" "$version" "$target" "$program" "$output"
  fi
}
build() {
  CARGO_TARGET_DIR="$work/target" cargo build -p headquarter-agent --bin headquarter-agent >&2
  pack "$1" "$work/target/debug/headquarter-agent$suffix" "$work/$2"
}
export CARGO_PROFILE_DEV_DEBUG=false
release=$(pack 0.0.0 "$binary" "$work/release")
old=$(build 0.0.0 old)
sed -i.bak '/^\[workspace.package\]/,/^\[/s/^version = .*/version = "0.0.1"/' Cargo.toml
new=$(build 0.0.1 new)

"${root[@]}" python3 -I "$ROOT/scripts/agent-computer-check.py" "$release" "$work/key.pem" "$old" "$new"
