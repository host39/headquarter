#!/usr/bin/env bash
# Signs an assembled agent release (ADR-012): minisign signs release.json with the release key
# from AGENT_RELEASE_KEY (the secret key file's text, created with `minisign -G -W`), then the
# signature is checked against the committed public keys, packages/protocol/release.pub, which
# the agent embeds (#31). SHA256SUMS is rewritten to cover every artifact release.json names, release.json, the signature
# and the SBOM; a named file that is missing stops it.
#
#   AGENT_RELEASE_KEY=... scripts/agent-sign.sh <output>
set -euo pipefail

output=${1-}
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
public="$ROOT/packages/protocol/release.pub"
if [[ ! -f "$output/release.json" ]]; then
  echo "Usage: $0 <output>, a directory assembled by scripts/agent-release.sh" >&2
  exit 2
fi
if [[ -z "${AGENT_RELEASE_KEY-}" ]]; then
  echo "AGENT_RELEASE_KEY is not set; see 'Releases' in apps/agent/README.md" >&2
  exit 1
fi
# One key per line; comment lines start with `untrusted comment:`.
mapfile -t keys < <(grep -v -e '^untrusted comment:' -e '^[[:space:]]*$' "$public" || true)
if [[ ${#keys[@]} -eq 0 ]]; then
  echo "No release public key in packages/protocol/release.pub; see 'Releases' in apps/agent/README.md" >&2
  exit 1
fi

key=$(mktemp)
trap 'rm -f -- "$key"' EXIT
chmod 0600 "$key"
printf '%s\n' "$AGENT_RELEASE_KEY" > "$key"
version=$(jq -r .version "$output/release.json")
minisign -S -s "$key" -m "$output/release.json" -x "$output/release.json.minisig" \
  -t "headquarter-agent $version" < /dev/null
verified=
for public in "${keys[@]}"; do
  if minisign -V -P "$public" -m "$output/release.json" -x "$output/release.json.minisig" \
    > /dev/null 2>&1; then
    verified=1
  fi
done
if [[ -z "$verified" ]]; then
  echo "The signature does not match a key in packages/protocol/release.pub" >&2
  exit 1
fi
artifacts=$(jq -r '.artifacts[].file' "$output/release.json")
mapfile -t files <<< "$artifacts"
(
  cd "$output"
  shopt -s nullglob
  # sha256sum fails on a file that is not there.
  sha256sum -- "${files[@]}" release.json release.json.minisig *.cdx.json > SHA256SUMS
)
