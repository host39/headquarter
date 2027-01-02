# Architecture

How Headquarter is built today, for what [IDEA.md](IDEA.md) asks. The engineering choices here and in the [decision records](adr/README.md) are not owner requirements unless a record says so. [multi-node-architecture.md](multi-node-architecture.md) holds the earlier design notes for the hub and agent split. It was written before the code, so this page wins where they differ.

## Priorities

1. **Consent and trust.** The idea rules out surveillance and new vulnerabilities, so the device decides last.
2. **Small footprint.** Routers keep routing and phones keep their battery.
3. **Works on its own.** The hub needs no other product, no AI service and no log store.
4. **Honest state.** Stale, unshared, unsupported and failed never look like success.

## Constraints

- The [rules](IDEA.md#rules) and [platforms](IDEA.md#platforms-and-constraints) of the idea.
- Layering and dependency direction from [ADR-001](adr/001-domain-driven-design.md), checked by [`boundaries.config.mjs`](../boundaries.config.mjs).
- Sign-in, sessions and roles come from RSAuth ([ADR-005](adr/005-authentication-with-rsauth.md)).

## Context

| Outside | Relation |
| --- | --- |
| People | Use the web portal in a browser or inside the Android app |
| Managed devices | Run the agent, which dials the hub and opens no port |
| AI clients, such as Copilot | Call `headquarter-mcp`, which calls the API with the person's session |
| Reverse proxy | Ends TLS in front of the portal and API, never in front of the device listener |
| ntfy and SMTP servers | Receive alerts when an operator configures them |
| VictoriaLogs | Stores log lines, optional |
| ZTNET | May install the agent as an optional part; the agent reports the local tailnet status ([ADR-006](adr/006-shared-device-component-with-ztnet.md)) |

## Domain Model

| Record | Rules |
| --- | --- |
| Device | Has one owner and one platform, waits for approval by default and is refused at once when revoked ([ADR-009](adr/009-device-enrollment-identity-and-trust.md)) |
| Enrollment token | Single use, short-lived, stored as a hash, carries the hub key pin |
| Device policy and owner policy | What is collected and accepted is their intersection; the device policy is the ceiling ([ADR-010](adr/010-consent-and-permission-model.md)) |
| Field and capability | A fixed catalog in the [protocol](../packages/protocol/README.md); a thing with no id cannot travel |
| Command | Sent by an administrator within the policy, optionally approved by the owner, ends as applied, failed, refused or unanswered |
| Telemetry | Latest value per field, and history for numbers only |
| Log source | Opted in per device, with its own level and retention |
| App | Read from the apps file; the database keeps only access levels and pins ([apps](apps.md)) |
| Alert | Judged on the hub from the latest readings, with silences and notices ([alerts](alerts.md), [ADR-019](adr/019-alerts.md)) |
| Release | A signed manifest with its artifacts ([ADR-012](adr/012-agent-packaging-signing-and-updates.md)) |
| Activity entry | Who did what to which device, append-only |

The domains in `packages/core` are `devices`, `telemetry`, `commands`, `logs`, `apps`, `alerts` and `releases`.

## Apps and Packages

| Part | Purpose and reason to exist | May depend on in the workspace |
| --- | --- | --- |
| `apps/api` | The hub server, composition root, device listener, jobs and operator commands | All server packages and `protocol` |
| `apps/web` | The portal, built to static files that the API serves | `contracts` |
| `apps/agent` | The agent for servers, routers and computers, also a library for Android | `protocol`, `os` |
| `apps/agent-android` | The Android app, which is the agent through JNI with its screens and the portal | `agent`, `protocol` |
| `apps/mcp` | Tools for AI clients, its own process so that a hub carries none of it | No workspace crate |
| `packages/core` | Entities, rules, services and ports | `protocol` |
| `packages/protocol` | Wire messages, catalog and policy, shared by hub and agents, without IO | None |
| `packages/contracts` | API shapes, TypeScript bindings and Zod validators for hub and portal | None |
| `packages/database` | PostgreSQL migrations and repositories | `core`, `protocol`, `logger` |
| `packages/middleware` | RSAuth guards, error mapping and request logs | `core`, `contracts` |
| `packages/logger` | Log subscriber | `core` |
| `packages/victorialogs` | Keeps the log store behind a port | `core`, `protocol` |
| `packages/notify` | Keeps the ntfy and mail libraries behind a port | `core` |
| `packages/os` | Operating system calls for the agent, the only crate with `unsafe` | None |

The [README](../README.md#package-map) has the crate names.

The Android agent is an embeddable library. It exposes enrollment, status, policy, on-demand reporting and disconnect over JNI. The standalone app implements its screens and portal navigation. An embedding app supplies its own control provider authority, so either app can operate the agent independently. Test actual host enrollment and packaging on the intended device separately from the library interface.

## Data

PostgreSQL holds devices, policies, latest values, numeric history, commands, Activity, alerts and releases. VictoriaLogs holds log lines when turned on. [server-data.md](server-data.md) lists every field, its reader and its lifetime, and [ADR-011](adr/011-metric-and-log-storage.md) the retention design.

Turning a field off deletes its stored history. Agents buffer reports and log lines, within a cap, while the hub is unreachable. A backup is the database dump, the device listener key and the environment file, and a restored dump needs `server restored` before the hub starts ([deployment](deployment-container.md#backups)).

## Interfaces

- **Portal and clients.** JSON over HTTPS under `/api/v1`, described by [OpenAPI](openapi.md), with types generated from the contracts crate ([ADR-004](adr/004-contracts-and-type-sharing.md)).
- **Agents.** HTTPS long poll under `/agent/v1` on a separate listener with mutual TLS and pinned keys on both sides ([ADR-008](adr/008-agent-transport-and-wire-protocol.md), [ADR-009](adr/009-device-enrollment-identity-and-trust.md)). Android reports from a periodic job and does not hold the poll open.
- **People.** RSAuth password sign-in with Administrator, Manager and User roles.
- **AI clients.** MCP over stdio, or over HTTP with its own OAuth sign-in ([MCP](mcp.md)).

## Shared Concerns

- **Security.** The [security review skill](../.claude/skills/headquarter-security-review/SKILL.md) lists the boundaries a change must keep.
- **Privacy.** Only shared fields are collected. The hub keeps no traffic history. Authorized live Palladium reads use a separate path from telemetry and leave no durable Activity payload ([ADR-014](adr/014-no-traffic-logs.md)).
- **Logs and errors.** [Structured logging](../.claude/rules/structured-logging.md) and [error messages](../.claude/skills/dotted-error-messages/SKILL.md).
- **Performance.** Agent binaries have size budgets (`scripts/agent-size.sh`).
- **Tests.** Rust and TypeScript unit tests, PostgreSQL tests, Bruno API tests, and agent package, router and emulator checks in CI ([commands](../CLAUDE.md#local-checks)).
- **Languages and accessibility.** The portal has English text only. No accessibility target is recorded.

## Deployment

The hub is one server binary with the built portal, run with PostgreSQL by [`deploy/compose.yaml`](../deploy/compose.yaml) behind a reverse proxy, with VictoriaLogs as an optional profile ([deployment](deployment-container.md)). `headquarter-mcp` is deployed apart. Agents ship as `.deb`, tarball, OpenWrt `.apk`, Android APK, Windows `.exe` and macOS `.pkg` from a tagged release workflow. Windows and macOS builds are switched off until the owner turns them on, and the release signing key is not yet in the tree, so no release verifies yet.

## Decisions

Each record holds its reason, rejected options and dates. This page did not check versions or vendor status again.

| Choice | Record |
| --- | --- |
| Rust and axum on PostgreSQL | [ADR-002](adr/002-database-migrations-and-seed.md), [ADR-003](adr/003-rust-backend-stack.md) |
| Two programs for ZTNET and the agent | [ADR-006](adr/006-shared-device-component-with-ztnet.md) |
| A blocking Rust agent for every device | [ADR-007](adr/007-agent-language-and-footprint.md) |
| PostgreSQL for metrics, VictoriaLogs for logs | [ADR-011](adr/011-metric-and-log-storage.md) |
| Android, iOS, Windows and macOS | [ADR-013](adr/013-android-agent-without-ui.md), [ADR-015](adr/015-android-app-screens.md), [ADR-016](adr/016-ios-scope.md), [ADR-017](adr/017-windows-agent.md), [ADR-018](adr/018-macos-agent.md) |

## Risks

- Container actions and uptime history are in the idea and are not built. The agent reads containers only.
- Footprint on the smallest routers, alone and beside a network component, needs measuring on hardware.
- Phone makers can delay background reports.
- Physical-device enrollment and coexistence need verification for each embedding application.
- The hub cannot report its own failure, so something else has to watch `/health`.
