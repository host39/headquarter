<!-- markdownlint-disable MD033 MD041 -->

<div align="center">

<img src="docs/brand/logo/svg/headquarter-icon.svg" width="88" height="88" alt="" />

# Headquarter

[![Status](https://img.shields.io/badge/status-preview-3D6782)](#roadmap)
[![License](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-lightgrey)](./LICENSE.md)

</div>

**Headquarter (HQ)** is the central control plane for the homelab. Think of it as an office.com style portal for everything running at home: one place to launch your apps, manage your Docker containers, watch the health of every service, and get alerted when something goes wrong.

**The [web preview](#getting-started) uses sample data.** The roadmap below also covers planned hub and agent capabilities.

> **Direction update:** Headquarter is expanding from managing a single machine to managing the whole network. A central hub (UI and API) plus a small agent installed on each device (servers, Raspberry Pis, routers, and so on), with device-specific capabilities and separate admin and user views. See [docs/multi-node-architecture.md](docs/multi-node-architecture.md).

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
- One grid of accessible apps, with personal pins first.
- Live status badge on each tile (up, degraded, down).
- Search across all registered apps.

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
- At-a-glance overview of the whole lab.

### 4. Alerting

- Configurable rules (service down, disk above threshold, container restarting in a loop, certificate expiring, and similar).
- Notification channels such as email, push, or chat webhooks.
- Alert history, acknowledgement, and silencing.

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

The portal uses React and Rsbuild. The hub scaffold uses Rust, axum and PostgreSQL.

## Security Considerations

Headquarter will have control over the Docker socket, which is effectively root access to the host. The design should account for this from day one:

- Require authentication for private data and management. Serve only public apps to signed-out visitors.
- Role based permissions (for example, read-only viewers versus operators).
- Prefer a Docker socket proxy over mounting the raw socket.
- Keep the portal on the internal network or behind a VPN or reverse proxy with SSO.
- Audit log of every container action.

## Roadmap

- [x] Decide on tech stack
- [ ] Design the hub and agent split (see [multi-node architecture](docs/multi-node-architecture.md))
- [ ] Minimal agent: enrollment, heartbeat, system metrics
- [ ] Admin view of all machines vs user view of available services
- [ ] Capability modules per device type (Docker, systemd, OpenWrt router hosts)
- [x] Project scaffolding and local dev setup
- [x] App launcher with editable sample data
- [ ] Docker host connection and container listing
- [ ] Container actions (start, stop, restart, logs)
- [ ] Health checks and status badges
- [ ] Host metrics dashboard
- [ ] Alert rules and notification channels
- [ ] Authentication and roles
- [ ] Deployment via Docker Compose

## Getting Started

Use Node.js 22.18+ on the 22.x line and pnpm 10.33.0. From the repository root, run

```sh
corepack enable
pnpm install --frozen-lockfile
make dev-web
```

Open <http://localhost:4000>. The preview runs without Docker, PostgreSQL or a device agent. Sample addresses are fictional and may not resolve. Use Ctrl/Cmd+K to search and Shift+? to browse shortcuts.

See the [portal roadmap](docs/portal.md) for the integration plan. Run `pnpm --filter @headquarter/web build` for a production bundle. Use `make check` with Rust stable, Clippy and rustfmt for workspace checks. See [environment variables](docs/env.md) for API configuration.

## Contributing

This is a personal homelab project. Ideas and issues are welcome in the issue tracker.

## License

Headquarter is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE.md). You may use, modify, and share it for noncommercial purposes. Commercial use is not permitted under this license.
