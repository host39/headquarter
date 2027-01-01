<!-- markdownlint-disable MD033 MD041 -->

<div align="center">

<img src="docs/brand/logo/svg/headquarter-icon.svg" width="88" height="88" alt="" />

# Headquarter

[![Status](https://img.shields.io/badge/status-early%20development-3D6782)](#roadmap)
[![License](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-lightgrey)](./LICENSE)

</div>

**Headquarter (HQ)** is the central control plane for the homelab. Think of it as an office.com style portal for everything running at home: one place to launch your apps, manage your Docker containers, watch the health of every service, and get alerted when something goes wrong.

> **Status:** Early development. The hub (API, web portal and MCP server) and the agents for Linux, OpenWrt, Android, Windows and macOS are built; alerts go out by push and email. Container actions and uptime history are not built yet.
>
> A central hub (UI and API) manages the whole network through a small agent installed on each device (servers, Raspberry Pis, routers, phones), with device-specific capabilities and separate admin and user views. See [docs/multi-node-architecture.md](docs/multi-node-architecture.md).

---

## Why

A homelab grows fast. Services end up scattered across ports, hosts, and bookmarks, and the only way to know something broke is when it stops working. Headquarter brings all of it under one roof:

- **One front door** to every self-hosted app.
- **One console** to manage containers without SSH-ing into a box.
- **One dashboard** to see whether everything is healthy.
- **One alerting pipeline** so problems find you, not the other way around.

## Core Features

### 1. App Launcher (the "portal")

- Tile-based home page linking to every self-hosted service.
- One grid of apps with their real icons, pinned apps first; no groups or categories.
- Live status badge on each tile (up, degraded, down).
- Search across all registered apps.
- Apps defined in a config file, each with an access level (Public, Signed-In Users, Managers, Administrators), and a signed-out page with the Public apps.

### 2. Docker Management

- List containers across one or more Docker hosts.
- Start, stop, restart, and remove containers.
- View logs (live tail and history).
- Inspect container details: image, ports, volumes, environment, resource usage.
- Pull and update images.
- Basic Docker Compose stack awareness.

### 3. Service and Health Monitoring

- Health checks for services (HTTP, TCP, ping, container health status).
- Host metrics: CPU, memory, disk, network, temperatures.
- Uptime history and response time graphs.
- Logs from devices and apps (systemd journal, containers, OpenWrt logread, log files) with retention per source.
- At-a-glance overview of the whole lab.

### 4. Alerting

- Built-in rules for memory, CPU, load, swap, temperature, disks, services, containers and devices that stop reporting, which a file can change ([docs/alerts.md](docs/alerts.md)).
- Push notifications through ntfy, and email.
- Alert history, acknowledgement, and silencing.
- Later: alerts for apps that are down and certificates that expire.

## Planned Architecture (draft)

```text
                 ┌──────────────────────────┐
                 │      Headquarter UI       │
                 │ (portal, dashboards, ops) │
                 └────────────┬─────────────┘
                              │
                 ┌────────────▼─────────────┐
                 │     Headquarter API       │
                 │ auth, config, scheduling  │
                 └──┬──────────┬─────────┬──┘
                    │          │         │
          ┌─────────▼───┐ ┌────▼─────┐ ┌─▼──────────┐
          │ Docker      │ │ Health   │ │ Alerting   │
          │ connector   │ │ checker  │ │ engine     │
          └─────────────┘ └──────────┘ └────────────┘
                    │          │         │
             Docker hosts   Services   Notification
                                       channels
```

The hub API is Rust (axum) on PostgreSQL, from the shared template. The device agent is Rust too: one static binary per CPU architecture for servers and routers ([ADR-007](docs/adr/007-agent-language-and-footprint.md)). The web portal is React, served by the API. The Android app is the agent of a phone and shows the portal ([ADR-015](docs/adr/015-android-app-screens.md)); other phone and desktop clients come later.

## Security Considerations

Headquarter will have control over the Docker socket, which is effectively root access to the host. The design should account for this from day one:

- Authentication required for every page and API call.
- Role based permissions (for example, read-only viewers versus operators).
- Prefer a Docker socket proxy over mounting the raw socket.
- Keep the portal on the internal network or behind a VPN or reverse proxy with SSO.
- Audit log of every container action.

## Roadmap

- [x] Decide on the agent stack
- [x] Design the hub and agent split (see [multi-node architecture](docs/multi-node-architecture.md))
- [x] Minimal agent: enrollment, heartbeat, system metrics
- [x] Admin view of all machines vs user view of available services
- [x] Capability modules per device type (Docker, systemd, OpenWrt router hosts)
- [x] Project scaffolding and local dev setup
- [x] App launcher with static configuration
- [x] Container listing through the agents
- [ ] Container actions (start, stop, restart, logs)
- [x] Health checks and status badges
- [x] Host metrics dashboard
- [x] Alert rules and notification channels
- [x] Authentication and roles
- [x] Deployment via Docker Compose

## Development

Headquarter started from [Rust Initialization](https://github.com/atb00ker/template-rust-init): a Rust (axum) API on PostgreSQL with a clean, domain-driven structure. It has the administration API, the web portal, the device agents and the Android app; other phone and desktop clients come later. Shared agent rules and skills live in [DotMCP](.claude/DEVELOPMENT.md).

### Prerequisites

- Rust stable (see `rust-toolchain.toml`; rustup installs it on first build)
- `curl` for fetching the pinned RSAuth browser vault source
- Node.js 22 (see `.nvmrc`) and pnpm 10 for the web app, Biome, markdownlint, the boundary check and Bruno
- Docker (for the local Postgres database)
- Make (optional, recommended)
- Optional: [`watchexec`](https://github.com/watchexec/watchexec) (`cargo install --locked watchexec-cli`) to restart the API on change

### Quick Start

```bash
make tools          # install the Rust WebAssembly target and wasm-bindgen CLI
make setup          # install, create .env.local with RSAuth secrets, start Postgres, migrate + seed
make dev            # Postgres, API on :3000, web app on :4000
```

The API applies pending PostgreSQL migrations before listening. For a hub, see [upgrades](./docs/deployment-container.md#upgrades).

Open <http://localhost:4000>. The first visit creates the administrator with `AUTH_SETUP_TOKEN`, which the API logs once at startup when it is not set. `GET http://localhost:3000/health` answers when the API is up. The OpenAPI document is at <http://localhost:3000/doc> and Swagger UI at <http://localhost:3000/ui>.

### Make Commands

| Command | Description |
| --- | --- |
| `make install` | Install pnpm and Cargo dependencies |
| `make tools` | Install the Rust WebAssembly target and pinned wasm-bindgen CLI |
| `make update` | Update dependencies within semver ranges |
| `make update-latest` | Update pnpm dependencies to latest stable; bump Cargo versions in `Cargo.toml` by hand |
| `make setup` | Install, copy env, start DB, migrate, seed |
| `make dev` | Start Postgres, then run the API and the web dev server |
| `make migrate` | Apply migrations and optional readonly grants |
| `make seed` | Apply local SQL seed files |
| `make migrations` | Scaffold a migration pair (`name=create_widgets`) |
| `make contracts` | Regenerate TypeScript bindings from the Rust contracts |
| `pnpm db:stop` / `pnpm db:reset` | Stop or reset the Postgres container |
| `make test` | Rust and TypeScript unit tests |
| `make audit` | Dependency advisories, licenses, and sources (needs `cargo-deny` and the network) |
| `make check` | Format, lint, type-check, test, and check dependency boundaries |
| `make build` | Web app and release API binaries |
| `make clean` | Wipe build output, dependencies, and the database volume |

After `make update` or `make update-latest`, run `make check` to catch breaking changes.

### Package Map

| Path | Package | Responsibility |
| --- | --- | --- |
| `apps/api` | `headquarter-api` | axum HTTP server, composition root, OpenAPI routes, and the `server` commands: migrate, release import, first administrator and session |
| `apps/web` | `@headquarter/web` | The web portal (React, Rsbuild, Tailwind): home, devices, apps, alerts, activity, logs and settings, and the signed-out page with the public apps; the API serves its build (`WEB_DIR`) |
| `apps/agent` | `headquarter-agent` | The device agent ([README](./apps/agent/README.md)): enrollment, identity, the hub connection, scheduling, the consent filter, capability modules behind Cargo features |
| `apps/agent-android` | `headquarter-agent-android` | The Android app: the device agent of a phone, its screens and the portal ([ADR-013](./docs/adr/013-android-agent-without-ui.md), [ADR-015](./docs/adr/015-android-app-screens.md)) |
| `apps/mcp` | `headquarter-mcp` | The MCP server for AI clients ([docs/mcp.md](./docs/mcp.md)): device, telemetry and command tools over stdio, or hosted over HTTP with its own OAuth sign-in, on the API with each person's own session; optional, a separate process outside the hub's image |
| `packages/core` | `headquarter-core` | Domain entities, services, ports, shared errors and types |
| `packages/database` | `headquarter-database` | Postgres pool, env, migrations, seed, sqlx repositories |
| `packages/middleware` | `headquarter-middleware` | CORS, the RSAuth adapter (access-level guards and the `Identity` caller, [ADR-005](./docs/adr/005-authentication-with-rsauth.md)), error handler, request id, request logger |
| `packages/logger` | `headquarter-logger` | tracing subscriber (readable locally, JSON elsewhere) |
| `packages/contracts` | `headquarter-contracts` + `@headquarter/contracts` | Shared DTOs: OpenAPI schemas, TypeScript bindings, Zod schemas |
| `packages/victorialogs` | `headquarter-victorialogs` | The optional log store: inserts, LogsQL queries, delete tasks and the storage size over VictoriaLogs' HTTP API |
| `packages/notify` | `headquarter-notify` | The channels of alerts: push through ntfy, email through SMTP |
| `packages/os` | `headquarter-os` | Operating system calls of the agent behind safe functions, the only crate with `unsafe` ([ADR-017](./docs/adr/017-windows-agent.md), [ADR-018](./docs/adr/018-macos-agent.md)) |
| `packages/protocol` | `headquarter-protocol` | Agent to hub wire protocol ([README](./packages/protocol/README.md)): messages, field catalog, capabilities, validation; no IO, builds for every agent target |

### Environment Variables

See [docs/env.md](./docs/env.md) for the full reference. `make setup` creates `apps/api/.env.local` from `apps/api/.env.sample` with new RSAuth secrets.

### Documentation

- **Idea and architecture**: [docs/IDEA.md](./docs/IDEA.md) and [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)
- **Architecture**: [docs/adr/001-domain-driven-design.md](./docs/adr/001-domain-driven-design.md) (layering, dependency rules, adding a domain end to end)
- **Rust backend stack**: [docs/adr/003-rust-backend-stack.md](./docs/adr/003-rust-backend-stack.md)
- **Contracts and TypeScript bindings**: [docs/adr/004-contracts-and-type-sharing.md](./docs/adr/004-contracts-and-type-sharing.md)
- **Migrations and seed**: [docs/adr/002-database-migrations-and-seed.md](./docs/adr/002-database-migrations-and-seed.md)
- **Authentication**: [docs/adr/005-authentication-with-rsauth.md](./docs/adr/005-authentication-with-rsauth.md) (use rsauth, never hand-rolled auth)
- **Environment variables**: [docs/env.md](./docs/env.md)
- **Data on the server**: [docs/server-data.md](./docs/server-data.md) (every stored field, who reads it and for how long)
- **OpenAPI / Swagger**: [docs/openapi.md](./docs/openapi.md)
- **Apps**: [docs/apps.md](./docs/apps.md) (the apps file, access levels, health checks, per-app log retention)
- **Alerts**: [docs/alerts.md](./docs/alerts.md) (built-in rules, the rules file, push and email, silences)
- **MCP**: [docs/mcp.md](./docs/mcp.md) (Headquarter's tools for AI clients and Copilot, `headquarter-mcp`)
- [Deploy the hub](./docs/deployment-container.md) with `deploy/compose.yaml`: the server, PostgreSQL, a reverse proxy for TLS, backups and the hub's own agent
- **Shared conventions** (what flows from this template to other repos, and how): [docs/template/README.md](https://github.com/atb00ker/template-rust-init/blob/main/docs/template/README.md)
- **Dependency updates**: [docs/dependency-updates.md](./docs/dependency-updates.md) (no release wait before `1.0.0`)
- [Agent instructions](./CLAUDE.md) for local commands, hooks, path rules and the shared DotMCP working agreement

## Contributing

This is a personal homelab project. Ideas and issues are welcome in the issue tracker.

## License

Headquarter is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE). You may use, modify, and share it for noncommercial purposes. Commercial use is not permitted under this license.

See [BRANDING.md](BRANDING.md) for logo and icon reuse, including in forks.
