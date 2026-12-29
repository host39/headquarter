# ADR-014: No Network Traffic Logs

## Status

Accepted (owner decision, 2026-12-20)

## Context

host39/ztnet#22 asked for a way for an administrator to tell private network traffic from internet exit traffic on a router, and suggested a Headquarter collector as one option. That would mean recording the connections a router or device makes and where they go. The owner rejected it: neither Headquarter nor ZTNET collects traffic logs anywhere. ZTNET records the same decision in its own ADR-004.

## Decision

- **No traffic logs.** The agent collects no per-connection, flow, conntrack, NetFlow or traffic logs from routers, servers, desktops or phones, and the hub stores and shows none. This is a permanent exclusion like call logs and browsing history ([ADR-010](./010-consent-and-permission-model.md)), not a field waiting to be added: the field catalog (`packages/protocol/src/catalog.rs`) gets no id for it, so it cannot travel.
- **Configuration and state stay.** Fields that describe how a device is set up remain: addresses, DNS, `net.tailnet` (which exit node, whether it is online), and on OpenWrt hosts, routes, DHCP leases, WireGuard peers (endpoint and last handshake, no byte counters) and firewall zone policies. None of them says what traffic passed.
- **ZTNET firewall Activity is not collected.** The blocked attempts that ZTNET's per-app firewall keeps on the device stay there; the agent has no source for them. The agent never reads Palladium's log.

## Consequences

### Positive

- An administrator cannot see what members browse or connect to through Headquarter, which keeps monitoring from turning into surveillance.
- No traffic data to store, cap or secure on the hub or on small routers.

### Negative

- Headquarter cannot answer which traffic left through an exit. Routing is checked by its configuration and state only.

### Other Programs' Logs

- The rule is that Headquarter never builds or turns on traffic logging itself. Log sources (`logs.journal`, `logs.logread`, admin-added paths) keep collecting whole lines from other programs once the owner shares them, even when a program such as `tailscaled`, or fw4 with logging turned on, writes a line about a connection. The owner confirmed on 2026-12-20 that the agent does not filter those lines.
