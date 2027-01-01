#!/usr/bin/env bash
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/ci-scope.sh"
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
cd "$fixture"
git init -q
git config user.name 'Scope test'
git config user.email 'scope@example.test'
git config commit.gpgsign false

commit() {
  git add -A
  git commit -qm fixture
}
expect() {
  local actual
  actual=$(bash "$script" "$1" "$2" | cut -d= -f2 | paste -sd ' ')
  if [[ "$actual" != "$3" ]]; then
    printf 'Expected rust, TypeScript, markdown, image and agent flags %s, got %s\n' "$3" "$actual" >&2
    exit 1
  fi
}

mkdir -p apps/api packages/contracts
touch README.md
commit
base=$(git rev-parse HEAD)
full='true true true true true'
expect workflow_dispatch "$base" "$full"
expect push invalid "$full"
expect pull_request "$base" "$full"
touch apps/api/server.rs
commit
expect pull_request "$base" 'true false false false false'
git mv apps/api/server.rs packages/contracts/index.ts
commit
expect push HEAD "$full"
expect push "$(git rev-parse HEAD^)" 'true true false false false'
git rm -q packages/contracts/index.ts
commit
expect push "$(git rev-parse HEAD^)" 'true true false false false'
mkdir -p packages/contracts
touch packages/contracts/schema.rs
commit
expect push "$(git rev-parse HEAD^)" 'true true false false false'
touch apps/api/Dockerfile
commit
expect push "$(git rev-parse HEAD^)" 'true false false true false'
mkdir -p apps/web/src
touch apps/web/src/index.tsx
commit
expect push "$(git rev-parse HEAD^)" 'false true false false false'
touch pnpm-lock.yaml
commit
expect push "$(git rev-parse HEAD^)" 'true true false true false'
mkdir -p scripts
touch scripts/vault-wasm.sh
commit
expect push "$(git rev-parse HEAD^)" 'true true false true false'
mkdir -p apps/agent/src
touch apps/agent/src/main.rs
commit
expect push "$(git rev-parse HEAD^)" 'true false false false true'
touch apps/agent/Cargo.toml
commit
expect push "$(git rev-parse HEAD^)" 'true false false true true'
mkdir -p apps/mcp/src
touch apps/mcp/src/main.rs
commit
expect push "$(git rev-parse HEAD^)" 'true false false false false'
touch apps/mcp/Cargo.toml
commit
expect push "$(git rev-parse HEAD^)" 'true false false true false'
mkdir -p deploy
touch deploy/compose.yaml
commit
expect push "$(git rev-parse HEAD^)" 'true false false true false'
touch 'new notes.md'
commit
expect push "$(git rev-parse HEAD^)" 'false false true false false'
touch Cargo.lock
commit
expect push "$(git rev-parse HEAD^)" 'true false false true true'
mkdir -p scripts
touch scripts/agent-build.sh
commit
expect push "$(git rev-parse HEAD^)" 'false false false false true'
mkdir -p packages/protocol
touch packages/protocol/lib.rs
commit
expect push "$(git rev-parse HEAD^)" 'true false false false true'
touch unknown
commit
expect push "$(git rev-parse HEAD^)" "$full"
