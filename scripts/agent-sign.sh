#!/usr/bin/env bash
# Signs an assembled agent release (ADR-012): minisign signs release.json with the release key
# from AGENT_RELEASE_KEY (the secret key file's text, created with `minisign -G -W`), then the
# signature is checked against the committed public key, apps/agent/release.pub, which the agent
# will embed (#31). SHA256SUMS is rewritten to cover the signature and every other file of the release.
#
#   AGENT_RELEASE_KEY=... scripts/agent-sign.sh <output>
set -euo pipefail

output=${1-}
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
public="$ROOT/apps/agent/release.pub"
if [[ ! -f "$output/release.json" ]]; then
  echo "Usage: $0 <output>, a directory assembled by scripts/agent-release.sh" >&2
  exit 2
fi
if [[ -z "${AGENT_RELEASE_KEY-}" ]]; then
  echo "AGENT_RELEASE_KEY is not set; see 'Releases' in apps/agent/README.md" >&2
  exit 1
fi
if [[ ! -f "$public" ]]; then
  echo "No release public key at apps/agent/release.pub; see 'Releases' in apps/agent/README.md" >&2
  exit 1
fi

key=$(mktemp)
trap 'rm -f -- "$key"' EXIT
chmod 0600 "$key"
printf '%s\n' "$AGENT_RELEASE_KEY" > "$key"
version=$(jq -r .version "$output/release.json")
minisign -S -s "$key" -m "$output/release.json" -x "$output/release.json.minisig" \
  -t "headquarter-agent $version" < /dev/null
minisign -V -p "$public" -m "$output/release.json" -x "$output/release.json.minisig"
(cd "$output" && sha256sum -- *.tar.gz *.json *.minisig > SHA256SUMS)
