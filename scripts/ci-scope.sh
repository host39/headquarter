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
  rust=false ts=false markdown=false image=false
  while IFS= read -r -d '' path; do
    case "$path" in
      *.md) markdown=true ;;
      apps/api/Dockerfile|.dockerignore|apps/api/src/bin/*|packages/database/migrations/*|packages/database/build.rs|\
      Cargo.lock|Cargo.toml|rust-toolchain.toml|.cargo/*|apps/api/Cargo.toml|apps/agent/Cargo.toml|packages/*/Cargo.toml)
        rust=true image=true
        [[ "$path" != packages/contracts/* ]] || ts=true ;;
      apps/agent/*|apps/api/*|packages/core/*|packages/database/*|packages/logger/*|packages/middleware/*|packages/protocol/*)
        rust=true ;;
      rustfmt.toml) rust=true ;;
      packages/contracts/*) rust=true ts=true ;;
      *) return 1 ;;
    esac
  done < "$paths"
  printf 'rust=%s\nts=%s\nmarkdown=%s\nimage=%s\n' "$rust" "$ts" "$markdown" "$image"
)

classify "${1-}" "${2-}" || printf 'rust=true\nweb=true\nmarkdown=true\nimage=true\n'
