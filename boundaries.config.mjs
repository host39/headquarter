// Dependency boundaries between workspace crates, checked by `make boundaries`
// (scripts/boundaries.mjs). Cargo already limits a crate to what its Cargo.toml lists; these
// rules stop the wrong entries from being added there.
//
// `from` is a crate name; `to` lists crates it must not depend on directly (normal or build
// dependencies; dev-dependencies are only compiled for tests and are not checked).

/** @type {{ forbidden: { name: string, severity: "error" | "warn", comment: string, from: string, to: string[], optional?: boolean }[] }} */
export default {
  forbidden: [
    {
      name: "native-no-apps",
      severity: "error",
      comment:
        "packages/native is shared by the Tauri apps: it must not depend on an app (apps/dap, apps/apk, apps/ios, apps/api)",
      from: "headquarter-native",
      to: ["headquarter-dap", "headquarter-apk", "headquarter-ios", "headquarter-api"],
      optional: true,
    },
    {
      name: "core-no-infrastructure",
      severity: "error",
      comment:
        "packages/core must not depend on database, apps, contracts, or HTTP/database/logging implementations",
      from: "headquarter-core",
      to: [
        "headquarter-api",
        "headquarter-contracts",
        "headquarter-database",
        "headquarter-logger",
        "headquarter-middleware",
        "headquarter-victorialogs",
        "rsauth",
        "axum",
        "hyper",
        "sqlx",
        "tower",
        "tower-http",
        "tracing-subscriber",
        "utoipa",
      ],
    },
    {
      name: "database-no-apps",
      severity: "error",
      comment: "packages/database must not depend on apps or HTTP crates",
      from: "headquarter-database",
      to: ["headquarter-api", "headquarter-middleware", "axum", "tower-http", "utoipa"],
    },
    {
      name: "middleware-no-database",
      severity: "error",
      comment: "packages/middleware must not depend on packages/database",
      from: "headquarter-middleware",
      to: ["headquarter-database", "sqlx"],
    },
    {
      name: "logger-no-database",
      severity: "error",
      comment: "packages/logger must not depend on packages/database",
      from: "headquarter-logger",
      to: ["headquarter-database", "sqlx"],
    },
    {
      name: "contracts-no-infrastructure",
      severity: "error",
      comment: "packages/contracts must stay transport-agnostic (no database, apps, axum, or sqlx)",
      from: "headquarter-contracts",
      to: ["headquarter-api", "headquarter-database", "axum", "sqlx"],
    },
    {
      name: "protocol-no-io",
      severity: "error",
      comment:
        "packages/protocol is compiled into every agent, including MIPS routers: no workspace crate, no IO, runtime, HTTP, TLS, database or OpenAPI crate",
      from: "headquarter-protocol",
      to: [
        "headquarter-api",
        "headquarter-contracts",
        "headquarter-core",
        "headquarter-database",
        "headquarter-logger",
        "headquarter-middleware",
        "rsauth",
        "axum",
        "hyper",
        "reqwest",
        "rustls",
        "sqlx",
        "tokio",
        "tower",
        "tower-http",
        "tracing-subscriber",
        "ts-rs",
        "utoipa",
      ],
    },
    {
      name: "victorialogs-adapter",
      severity: "error",
      comment:
        "packages/victorialogs implements the core's LogStore over VictoriaLogs' HTTP API (ADR-011): no app, database, server or OpenAPI crate",
      from: "headquarter-victorialogs",
      to: [
        "headquarter-api",
        "headquarter-contracts",
        "headquarter-database",
        "headquarter-middleware",
        "axum",
        "sqlx",
        "tower-http",
        "utoipa",
      ],
    },
    {
      name: "agent-no-hub",
      severity: "error",
      comment:
        "apps/agent runs on routers (ADR-007): only the protocol crate from the workspace, one blocking thread, no async runtime, HTTP client or server, database or OpenAPI crate",
      from: "headquarter-agent",
      to: [
        "headquarter-api",
        "headquarter-contracts",
        "headquarter-core",
        "headquarter-database",
        "headquarter-logger",
        "headquarter-middleware",
        "rsauth",
        "axum",
        "hyper",
        "reqwest",
        "ureq",
        "sqlx",
        "tokio",
        "tower",
        "tower-http",
        "tracing-subscriber",
        "ts-rs",
        "utoipa",
      ],
    },
    {
      name: "mcp-api-client",
      severity: "error",
      comment:
        "apps/mcp is a client of the API like any other (docs/mcp.md): no workspace crate, no database or OpenAPI crate; axum only serves its own HTTP transport",
      from: "headquarter-mcp",
      to: [
        "headquarter-api",
        "headquarter-contracts",
        "headquarter-core",
        "headquarter-database",
        "headquarter-logger",
        "headquarter-middleware",
        "headquarter-protocol",
        "sqlx",
        "tower-http",
        "utoipa",
      ],
    },
  ],
};
