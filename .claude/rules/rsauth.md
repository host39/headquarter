---
paths:
  - "packages/middleware/src/auth.rs"
  - "**/*auth*"
  - "**/*session*"
  - "**/*password*"
---

# RSAuth Integration

For account features, follow [DotMCP security](https://github.com/atb00ker/dotmcp/blob/main/development/rules/SECURITY.md) and the [RSAuth integration guide](https://github.com/atb00ker/rsauth/blob/main/docs/integration.md).

[ADR-005](../../docs/adr/005-authentication-with-rsauth.md) describes the integration boundary. RSAuth's router is mounted at `/api` in `apps/api/src/routes/mod.rs`; each Headquarter route group sits behind `guard(auth, level)`. Keep RSAuth types in the adapter `packages/middleware/src/auth.rs` (and the composition root), outside `packages/core`, which holds the four levels as `Level` and `Caller`. Reference `auth.users (id)` for account relationships.
