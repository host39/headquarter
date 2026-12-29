# ADR-006: Shared Device Component With ZTNET

## Status

Accepted. The owner confirmed this decision on 2026-12-19 (#5, host39/ztnet#3): installing ZTNET also makes the Headquarter connection when the person turns it on.

## Context

Headquarter and ZTNET both put software on the same devices: phones, Linux hosts, and small OpenWrt routers with roughly 8 to 16 MB of flash and 128 MB of RAM. The requirements ask both projects to decide, before either builds a device component, whether a person who wants both installs and maintains one thing or two, while keeping a Headquarter-only install for monitoring alone.

The owner decided on 2026-12-14 that ZTNET is the superset: ZTNET runs on its own or optionally bundles everything Headquarter does, and the details belong to the ZTNET work.

The two components are very different in kind:

- ZTNET's network component joins a Tailscale or Headscale network. Joining needs the Tailscale control protocol, so the component follows upstream Tailscale code, which is written in Go, is security sensitive, and must stay easy to sync with upstream releases (host39/ztnet#5). Its keys reach every device on the private network.
- Headquarter's agent is greenfield: it reports consented telemetry and runs approved actions against the Headquarter hub, with its own device identity (#20) and a footprint chosen in #18.

## Decision

Two programs, one optional bundle, one owner for each:

- **Headquarter owns the device agent.** It is the only implementation of monitoring and management on a device: the agent binary, its protocol and field catalog (#25), enrollment and device identity (#20), consent (#21), and its packages (#23). A Headquarter-only install is this agent alone.
- **ZTNET owns the network component and the bundle.** A ZTNET install is the network component, plus the Headquarter agent when the person turns it on. ZTNET ships the Headquarter agent's released package unchanged; it never forks it or copies monitoring code into the network component.
- **Two processes on Linux and OpenWrt.** The network component and the agent run as separate processes with separate credentials: a tailnet node key and a Headquarter device key. Neither reads the other's keys, so a fault in one does not hand over the other's trust.
- **One setup step for people who want both.** ZTNET's installer and packages pull in the Headquarter agent and can take both the network token and the Headquarter enrollment token in the same step. Each enrollment still follows its own project's rules.
- **Network status reaches Headquarter through the agent.** When both are installed, the Headquarter agent reports network status (interface, addresses, online state) through a capability module that reads the network component's local status, behind the same consent as any other field (#105). ZTNET adds no Headquarter code for this.
- **System logs come with the bundle.** The agent ZTNET installs offers every log source a Headquarter-only install offers, not only application logs: the systemd journal on Linux, `logread` on OpenWrt, Docker and Podman logs and added file paths (#36). The network component logs to the journal or `logread`, so its own lines arrive the same way. Consent is unchanged: the device config is the ceiling and the owner shares each source on the hub.
- **Packages per platform.** Linux and OpenWrt each get two packages, the agent and the network component, and ZTNET's package declares the agent as an optional dependency. Android uses the shared agent library described below.
- **Compatibility.** Before 1.0.0 there is none: a ZTNET release names the Headquarter agent release it bundles, and the agent states its protocol version when it enrolls (#19). No shims or older-version paths.
- **Footprint.** The router budget is measured for the agent alone (#18, #14) and for the agent beside the network component (host39/ztnet#15). If the pair does not fit the smallest router class, the bundle is not offered there; the agent alone still is.

## Android

ZTNET can include Headquarter's `:agent` Gradle library and offer enrollment after the person turns it on. The host app supplies its own settings and passes the hub address, token and device policy to the agent. The library stores a separate Headquarter device key in the host app's private storage and runs its own persisted reporting job. The Android sandbox separates the Headquarter and ZTNET installations. Within ZTNET, the agent shares the app's Android identity, so ZTNET must keep the tailnet and Headquarter credentials in their respective components.

The standalone Headquarter app includes the same library alongside its own screens and portal. A local disconnect stops the reporting job and removes the agent's enrollment from that installation. Hub administrators revoke the corresponding device in the portal.

## Consequences

### Positive

- A Headquarter-only install carries no VPN code, and the agent's router build stays as small as #18 makes it.
- The network component stays close to upstream Tailscale, so security fixes and releases sync without merging monitoring code.
- Monitoring code exists once, in Headquarter, and both products ship the same agent.
- On Linux and OpenWrt, separating the processes keeps tailnet keys out of the agent and the agent's key out of the network component.

### Negative

- Two processes use more memory than one merged binary would, which matters most on the smallest routers.
- A person who wants both enrolls twice, even if in one step.
- ZTNET releases depend on Headquarter agent releases for the bundle.

### Neutral

- The agent language from #18 does not need to match the network component's language.
- Which router classes get the bundle is a measurement result, not decided here.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| One merged binary that does both | Ties monitoring code to upstream Tailscale sync, forces VPN code onto Headquarter-only users, and puts both trust domains in one process |
| A third shared component that both products plug into | A product with no clear owner and code nobody needs yet; the agent's capability modules already cover the shared part |
| Headquarter hosts the network capability | Contradicts the owner's decision that ZTNET is the superset, and makes Headquarter carry VPN code |
| Fully separate products with no bundle | Contradicts the owner's decision that ZTNET can bundle Headquarter and leaves people who want both with two setups |

## References

- [Product requirements](../product/requirements.md), device component and router sections
- [Multi-node architecture](../multi-node-architecture.md), core agent plus capability modules
- Bundle work: #105 (network status field), host39/ztnet#27 (Linux bundle), host39/ztnet#28 (OpenWrt bundle)
- Issues #5, #18, #19, #20, #21, #23, #25, and host39/ztnet#3, host39/ztnet#5, host39/ztnet#15
