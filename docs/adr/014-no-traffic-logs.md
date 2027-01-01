# ADR-014: No Network Traffic Logs

## Status

Accepted (owner decision, 2026-12-20)

## Context

host39/ztnet#22 asked for a way for an administrator to tell private network traffic from internet exit traffic on a router, and suggested a Headquarter collector as one option. That would mean recording the connections a router or device makes and where they go. The owner rejected it: neither Headquarter nor ZTNET collects traffic logs anywhere. ZTNET records the same decision in its own ADR-004.

## Decision

- **No traffic-log collection.** The agent collects no per-connection, flow, conntrack, NetFlow or traffic logs from routers, servers, desktops or phones. The field catalog (`packages/protocol/src/catalog.rs`) permanently excludes this telemetry, alongside call logs and browsing history ([ADR-010](./010-consent-and-permission-model.md)).
- **Configuration and state stay.** Fields that describe how a device is set up remain: addresses, DNS, `net.tailnet` (which exit node, whether it is online), and on OpenWrt hosts, routes, DHCP leases, WireGuard peers (endpoint and last handshake, no byte counters) and firewall zone policies. None of them says what traffic passed.
- **ZTNET firewall Activity is not collected.** The agent does not collect the blocked attempts retained by ZTNET's per-app firewall.
- **On-demand Palladium Activity.** [Headquarter #208](https://github.com/host39/headquarter/issues/208) adds a separate live read of firewall decisions that Palladium already retains on the connected device. The device opts in and Palladium grants the local agent access. Headquarter checks the current browser session and device authorization before dispatch and again before delivery. Destination details require the separate local grant. The firewall endpoint uses the enrolled live connection and serves responses with `Cache-Control: no-store`; Activity payloads stay out of durable hub and agent storage, logs and backups. The device's own retention policy determines how far back a person can read. See [Live Firewall Reads](../server-data.md#live-firewall-reads).

## Consequences

### Positive

- General device monitoring excludes members’ browsing and connections. Device-retained firewall decisions are available only in the opted-in, authorized live view.
- The hub keeps no traffic history. Each device sets its own firewall Activity retention.

### Negative

- Headquarter checks routing from its configuration and state. Its firewall view covers only decisions the connected device retained.

### Other Programs' Logs

- The rule is that Headquarter never builds or turns on traffic logging itself. Log sources (`logs.journal`, `logs.logread`, admin-added paths) keep collecting whole lines from other programs once the owner shares them, even when a program such as `tailscaled`, or fw4 with logging turned on, writes a line about a connection. The owner confirmed on 2026-12-20 that the agent does not filter those lines.
