#!/usr/bin/env bash
# Tries an agent release binary on this Windows computer (#93): builds two test agents that trust a
# throwaway release key, the second one version newer, then runs scripts/agent-computer-check.py,
# which installs, enrolls, updates, rolls back and uninstalls. For CI runners, in Git Bash with
# administrator rights: it changes the computer.
#
#   scripts/agent-computer-check.sh <release binary>
set -euo pipefail

binary=$(realpath "${1:?Usage: $0 <release binary>}")
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# The key goes into a copy of the source, never into the checkout.
mkdir "$work/source"
git -C "$ROOT" archive HEAD | tar -x -C "$work/source"
cd "$work/source"
openssl genpkey -algorithm ed25519 -out "$work/key.pem"
{
  echo 'untrusted comment: test'
  { printf 'Edhqtest00'; openssl pkey -in "$work/key.pem" -pubout -outform DER | tail -c 32; } | base64 -w 0
  echo
} > packages/protocol/release.pub

build() {
  CARGO_TARGET_DIR="$work/target" cargo build -p headquarter-agent --bin headquarter-agent
  cp "$work/target/debug/headquarter-agent.exe" "$work/$1.exe"
}
export CARGO_PROFILE_DEV_DEBUG=false
build old
sed -i '/^\[workspace.package\]/,/^\[/s/^version = .*/version = "0.0.1"/' Cargo.toml
build new

python3 -I "$ROOT/scripts/agent-computer-check.py" "$binary" "$work/key.pem" "$work/old.exe" "$work/new.exe"
