#!/usr/bin/env bash
# Only skip checks for positively identified paths. Include both sides of renames.
set -eu

classify() (
  case "$1" in
    push|pull_request) ;;
    *) return 1 ;;
  esac
  [[ "$2" =~ ^[0-9a-f]{40}$ ]] || return 1
  git merge-base --is-ancestor "$2" HEAD 2>/dev/null || return 1

  paths=$(mktemp) || return 1
  trap 'rm -f -- "$paths"' EXIT
  git diff --no-renames --name-only -z "$2" HEAD -- > "$paths" || return 1
  [[ -s "$paths" ]] || return 1
  rust=false ts=false markdown=false image=false agent=false
  while IFS= read -r -d '' path; do
    case "$path" in
      *.md) markdown=true ;;
      apps/web/*) ts=true ;;
      pnpm-lock.yaml|pnpm-workspace.yaml|scripts/web.compress.mjs|scripts/vault-wasm.sh) ts=true image=true rust=true ;;
      scripts/portal-browser.mjs) ts=true ;;
      apps/api/Dockerfile|.dockerignore|apps/api/src/bin/*|packages/database/migrations/*|packages/database/build.rs|\
      Cargo.lock|Cargo.toml|rust-toolchain.toml|.cargo/*|apps/api/Cargo.toml|apps/agent/Cargo.toml|apps/agent-android/Cargo.toml|apps/mcp/Cargo.toml|\
      packages/*/Cargo.toml)
        rust=true image=true
        [[ "$path" != packages/contracts/* ]] || ts=true
        case "$path" in
          Cargo.lock|Cargo.toml|.cargo/*|apps/agent/Cargo.toml|apps/agent-android/Cargo.toml|packages/os/Cargo.toml|packages/protocol/Cargo.toml) agent=true ;;
        esac ;;
      apps/agent/*|apps/agent-android/*|packages/os/*|packages/protocol/*) rust=true agent=true ;;
      apps/api/*|apps/mcp/*|packages/core/*|packages/database/*|packages/logger/*|packages/middleware/*|\
      packages/notify/*|packages/victorialogs/*)
        rust=true ;;
      scripts/agent-*|scripts/containers-proxy-*) agent=true ;;
      deploy/*|scripts/deploy-check.sh) rust=true image=true ;;
      rustfmt.toml) rust=true ;;
      packages/contracts/*) rust=true ts=true ;;
      *) return 1 ;;
    esac
  done < "$paths"
  printf 'rust=%s\nts=%s\nmarkdown=%s\nimage=%s\nagent=%s\n' "$rust" "$ts" "$markdown" "$image" "$agent"
)

classify "${1-}" "${2-}" || printf 'rust=true\nts=true\nmarkdown=true\nimage=true\nagent=true\n'
