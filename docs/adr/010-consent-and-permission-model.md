# ADR-010: Consent and Permission Model

## Status

Accepted (recommended default from the #21 research; the owner may still change it). Four points are marked **Awaiting the owner** below.

## Context

Headquarter promises Intune-like administration "without turning monitoring into surveillance". The requirements give the device owner control over each kind of data and over whether anything may be changed, make read-only enrollment real, and keep reading and changing apart: reporting DNS never grants changing DNS. DNS reporting starts on but is opt-out, location is off and never requested until enabled, call logs are never collected, and every field has its own control (R10, R11, R19 to R23, R30). Logs carry personal data, so each log source needs its own consent (#36, #51).

Issue #21 asks who may read and change what: the roles, how a device is linked to its owner, the field catalog, the write capabilities of the first release, where each rule is enforced, where the owner edits a headless device's policy and which side wins, and the audit rules. It blocks #25 (protocol crate and catalog), #7 (telemetry) and #8 (commands and audit).

Constraints from earlier decisions and from the owner:

- People sign in through RSAuth with the roles `administrator`, `manager` and `user` ([ADR-005](./005-authentication-with-rsauth.md)). Signed-out guests see only Public app tiles. The four access levels (Public, Signed-In Users, Managers, Administrators, each including the ones above) are the whole model: no per-person or per-group lists (#35, decided 2026-12-18).
- The owner is an RSAuth user chosen on the enrollment token, and Read Only is a token binding the agent cannot change ([ADR-009](./009-device-enrollment-identity-and-trust.md)).
- ADR-009 already set the security ceiling: the hub can request only capabilities enabled in the agent's own config file and cannot widen that local policy, so a compromised hub can do no more than each device allows.
- Reports hold only fields the local policy allows, the hub rejects fields the device's policy does not allow, commands are typed capability ids with an outcome of Applied, Failed or Refused, and the agent fetches the hub's policy view with Settings ([ADR-008](./008-agent-transport-and-wire-protocol.md)).
- The UI design in #10 draws a Permissions tab per device: Shared Fields with a Shared switch and a history choice (Latest Only, 7, 30, 90 days) next to each, write capabilities (Update Agent, Update host39 Apps, Change DNS Servers, and on OpenWrt host entries and static routes, with "Not supported" where a platform lacks one), Ask Me Before Each Change, and the reporting interval. The design notes say the owner edits a headless device's sharing from its device page in the portal.
- This phase builds the agent and the administration API only. Screens are named here only to say what the API must support.

## Decision

### Summary

- **Two layers, and the narrower one wins.** The **device policy** lives in the agent's config file on the device and is the ceiling. The **owner policy** lives on the hub and is what the owner switches in the portal. What the agent collects and what the hub accepts is their intersection. Turning something on needs both; turning it off needs either.
- **Only the owner edits the owner policy.** Administrators cannot change another person's sharing or see a value the owner has not shared; they see that it is hidden.
- **Unshared data is never collected.** The agent does not read a field that is off, so it never filters data after the fact, and a permission such as location is not requested until the field is on.
- **Writes are off until both layers enable them,** and Read Only removes every write capability, including agent updates.
- **The hub checks first, the agent decides last.** The hub refuses early so the portal can say why; the agent is the final authority and refuses anything outside the intersection.
- **Changes are audited** on the hub. This includes every policy change on either layer, every command with its outcome, and ownership and read-only changes. Owner changes to delegated firewall read grants are audited as consent metadata. Live firewall queries and results are transient.

### Roles and the Device Owner

| Who | Apps | Devices |
| --- | --- | --- |
| Guest (signed out) | Public tiles only | Nothing |
| User | Up to Signed-In Users | Every collected value and sharing settings on their own devices. Activity recorded during their ownership while the device exists |
| Manager | Up to Managers | Their own devices as a User; for other devices the list, online state, last seen and owner, no field values (**Awaiting the owner**, see Open Questions) |
| Administrator | All, and manages them | All devices: shared values, "Hidden by owner" markers for the rest, enrollment, approval, revocation, commands within the owner's permissions |

- **Ownership.** Every device has exactly one owner, an RSAuth user, set from the enrollment token. Administrators can own devices like anyone else; on their own devices they hold both roles.
- **Changing the owner** is an administrator action, audited, and resets the owner policy to the catalog defaults for the new owner. Personal fields start Off on reassignment, including when an administrator assigns the device to themselves. The device policy still limits sharing.
- **A disabled or deleted owner account** leaves the owner policy as it was; the device keeps reporting what was shared until an administrator assigns a new owner or revokes the device.
- **Commands** are sent by administrators only in the first release, and only within what the owner allows. An owner who is not an administrator changes their own device locally.
- The roles stay RSAuth's three plus signed-out guests. Device ownership is a relation, not a fifth level.

### The Field Catalog

The catalog lives in the shared protocol crate (#25), so the agent, the hub and the clients read one list. Each read field has:

| Attribute | Meaning |
| --- | --- |
| Id | Short, stable, dotted (`net.dns`, `logs.journal`); the only way a value can travel, so a thing with no id cannot be sent |
| Category | Device, Health, Network, Apps, Containers, Router, Logs, Location |
| Platforms | Where it exists; elsewhere it shows as Not Supported |
| Class | Standard, Personal or Sensitive (sets the default, see below) |
| Default | On or Off for the owner policy at enrollment |
| History | Whether it can keep history and the default (Latest Only, 7, 30 or 90 days); the owner may choose shorter or longer within what #22 allows |
| Settings | Extra owner choices, for logs the minimum level and retention |

**Defaults by class:**

- **Standard** fields default to On. They describe the machine, not a person.
- **Personal** fields describe people or what they do: logs, DHCP leases, router host entries, container and app lists. They default to On only when the owner created the enrollment token themselves (an administrator enrolling their own server), and Off otherwise (an administrator enrolling someone else's device).
- **Sensitive** fields default to Off everywhere and also start Off in the device policy, so turning one on needs the owner both in the portal and on the device. Location is the only Sensitive field planned, for Android in a later phase; the app requests the location permission only after both are on.

**First-release catalog** (Linux and OpenWrt; #25 fixes the ids):

| Category | Fields | Class |
| --- | --- | --- |
| Device | Hostname, OS and version, kernel, model, uptime | Standard |
| Health | CPU, memory, disk use per mount, load, temperature where present, battery where present | Standard |
| Network | Addresses per interface with kind (local, WireGuard, Tailscale), DNS servers (default On, opt-out per R21) | Standard |
| Apps | Installed host39 app versions and update status | Standard |
| Containers | Docker and Podman containers and their state (#37) | Personal |
| Router (OpenWrt) | Host entries, static routes, DHCP leases, WireGuard peers, firewall summary | Personal |
| Logs | One field per source: `logs.journal`, `logs.docker`, `logs.podman`, `logs.logread`, and one per administrator-added path | Personal |

**Operational data is not a field.** Online state, last seen, platform, agent and protocol version, the capability list and the device policy summary are needed to run the device at all; they are always sent and the Permissions tab lists them as "Always shared" so nothing is hidden from the owner.

**Never collected.** Call logs, SMS, contacts, browsing history, keystrokes, screen contents, clipboard, camera, microphone and file contents (other than log files the owner allows) have no id in the catalog. Adding one later is an ADR change, not a setting (R10).

**Log sources.** A source the agent cannot find shows as Not Installed and cannot be switched on (#36). An administrator may propose a file path (wildcards allowed) on any device, but the path is collected only when it matches a path the device policy allows, after the agent resolves symlinks and `..`. The device policy allows no file paths by default. Container logs follow the container source's consent first; the app access level (#35) then decides who may read an app's logs on the hub.

As built (#36, #51): the sources are the Personal fields `logs.journal`, `logs.docker`, `logs.podman` (Linux) and `logs.logread` (OpenWrt), each with an owner-chosen minimum level (default Info And Above) and retention. File paths are a separate list: the device policy's `paths` (the agent config's patterns) is the ceiling, an administrator adds a pattern on the hub, and it starts shared only when that administrator owns the device. The owner or an administrator removes a pattern, which deletes its lines. Without a log store the hub strips log sources from the settings it sends.

### Write Capabilities

Each capability in the catalog has an id, the platforms that support it, an argument schema the agent validates, and whether Ask Me Before Each Change can apply.

| Capability | Platforms | Notes |
| --- | --- | --- |
| `agent.update` | Linux, OpenWrt | Only signed releases (ADR-009); with Read Only, the OS package manager updates the agent instead |
| `dns.servers` | OpenWrt | Upstream DNS servers (#30) |
| `hosts.entries` | OpenWrt | Add, change, remove host entries (#30) |
| `routes.static` | OpenWrt | Add, change, remove static routes (#30) |
| `tailnet.refresh` | OpenWrt | Read the tailnet's device names for the LAN now, on a router with ZTNET (`ztnet refresh`, ZTNET #28) |

Update host39 Apps and container actions (#37) appear in the design but are left out of the first release; each gets its id when its issue is built. Linux DNS changes are not planned.

- **Every capability defaults to Off** in both layers. Reporting a field never turns on the capability that changes it.
- **Read Only** is a token binding that the agent receives at enrollment and keeps beside its key. While it is set, the agent loads no capability whatever the rest of the config says, the hub refuses every command, and the portal shows the capability switches as locked. Leaving Read Only takes root on the device (`headquarter-agent allow-changes`, or editing `read_only` in the config when it says so) and an administrator action in the portal; both are audited. No re-enrollment is needed.
- **Ask Me Before Each Change** is per device and default Off. When on, a command waits as Awaiting Owner until the owner approves it in the portal (or, on phones later, in the app). It does not apply when the owner sends the command themselves. A command not approved before it expires shows as Expired.

### Where the Policy Lives and Which Side Wins

| Layer | Where | Who edits it | What it holds |
| --- | --- | --- | --- |
| Device policy | The agent's config file (UCI on OpenWrt), owned by root, mode `0600` | Whoever has root on the device; on phones later, the phone's user in the app | Which fields and capabilities may ever be on, allowed log paths, Read Only |
| Owner policy | Hub database, one row per device and item, with a version | The device owner in the portal or API | Shared on or off, history, log level and retention, capabilities on or off, Ask Me, report interval |

- **Defaults of the device policy at install:** every Standard and Personal field allowed, Sensitive fields not allowed, no file log paths, no write capability. So a fresh device is governed by the owner policy for reading and by both for writing, and the owner of a headless device never has to edit a file to share or stop sharing.
- **Effective policy = device policy ∩ owner policy.** The agent sends a summary of its device policy in the Capabilities message (ADR-008) whenever it changes. The portal disables a switch the device does not allow and says "Off on this device".
- **The agent keeps the last owner policy it received** in its state directory (written only when it changes), so after a reboot without the hub it collects only what was last agreed. Before it has ever received one, it collects nothing but operational data.
- **Changes take effect** on the hub at once (it rejects samples of a field that was turned off, including ones buffered on the device) and on the agent at its next poll answer, which while connected is one round trip (ADR-008).

### Enforcement

**On the agent (final authority):**

- Collects only fields in the effective policy; never reads, buffers or sends anything else.
- Refuses a command when its capability is outside the effective policy, Read Only is set, the platform does not support it, or the arguments fail the schema. The Result is Refused with a reason id (for example `policy.device_off`, `policy.owner_off`, `read_only`), and the agent logs the refusal locally.
- Re-checks the policy at run time, not only when the command arrives.

**On the hub (first check, and protection of stored data):**

- Accepts report fields only when they are in the owner policy and in the device's last reported policy summary; anything else is dropped and counted per device.
- Before queueing a command, checks in order: the requester is an administrator; the device is Active; it is not Read Only; the capability is supported, on in the owner policy and allowed in the device policy summary; the arguments pass the schema; Ask Me (then Awaiting Owner). A failure is shown at once and nothing reaches the device.
- Filters every read API by the viewer's role and ownership (the table under Roles). A field that is off returns a "Hidden by owner" marker, never a value.

### Revocation of Consent

- **Turning a field off** stops collection, and the hub deletes the field's stored history for that device. The portal asks for confirmation and says the history goes with it. Turning it on again starts fresh. (**Awaiting the owner**: delete or let it expire.)
- **Turning a capability off** cancels its commands that are still Queued or Awaiting Owner (shown as Cancelled, permission removed). A command already Sent is refused by the agent if the new policy arrived first; otherwise it runs, which the audit shows.
- **Lowering a log level or retention** applies to new lines; stored lines past the new retention are deleted at the next daily cleanup (#46).
- **Revoking the device** (ADR-009) stops everything; its history is kept under Archived until an administrator deletes it (#22).

### Audit

The hub keeps an append-only audit log: no API updates or deletes entries, and retention is set in #22.

| Event | Recorded |
| --- | --- |
| Owner policy change | Who, device, item, old and new value, when, through portal or API |
| Device policy change | Device, the difference between the old and new policy summary, when the hub saw it, marked "changed on the device" |
| Command | Requester, devices, capability, arguments, approval (who and when for Ask Me), and the time of each state: Queued, Awaiting Owner, Sent, Applied, Failed, Refused with reason, Expired, No Result, Cancelled |
| Ownership and Read Only | Who changed it, old and new owner or value |
| Enrollment and identity | Tokens, approvals, rejections, rotations, revocations (ADR-009) |

- **Owners see entries recorded during their ownership** while the device exists, including who sent which command. A transfer takes effect before its audit entry is written. Administrators see every entry, including those for deleted devices and those with no known owner. See [Device Activity](../server-data.md#device-activity).
- Secrets never enter the audit log; command arguments are stored as sent, since the first-release capabilities carry no secrets.

### Open Questions Taken With the Suggested Default

These follow the suggestions made so far and are **awaiting the owner**:

1. **Unshared fields:** administrators see the field with a "Hidden by owner" marker, never the value. The alternative was to omit the row.
2. **Refused changes:** the portal shows the reason only (for example "Changes are off on this device"), with no Ask Owner button. The owner sees the refusal in the device's Activity.
3. **What Managers see of other people's devices:** the list, online state, last seen and owner, no field values. The alternative is shared values read-only.
4. **History on opt-out:** deleted at once. The alternative is to keep it until its retention ends.

## Consequences

### Positive

- The owner of a headless device controls sharing from the portal, with no file to edit, while the device's config file still bounds a compromised hub (ADR-009's ceiling holds).
- Off means not collected, so turning a field off protects the data on the device, in transit and on the hub alike.
- One catalog in the protocol crate drives the agent, the hub checks and the Permissions screen, and things that must never be collected cannot be expressed.
- Read and write stay separate at every point: different catalog entries, different defaults, and Read Only enforced on both sides.
- Owners can see who changed what on their devices.

### Negative

- Two layers mean two places to look when something is off; the portal must show "Off on this device" and "Off by owner" distinctly.
- Personal defaults depend on who created the token, which may surprise an administrator who enrolls a server for someone else and finds its logs off.
- Deleting history when a field is turned off cannot be undone.
- Ask Me in the first release is approved through the hub, so it does not protect against a compromised hub (the device policy still does).
- The agent writes its last owner policy to flash on every change; changes are rare, so wear is negligible, but it is one more file to keep across `sysupgrade`.

### Neutral

- The hub stores consent as rows with a version; ADR-008's settings version doubles as the policy version.
- An owner who is also an administrator manages their own devices with no extra steps.
- Phones (a later phase) fit the same model, with the device policy in the app.

## Risks

- **Root on the device beats everything.** The device policy protects the owner from the hub, not from whoever has root on the device. On a headless server the owner and root are often different people; this is stated, not solved.
- **Consent for other people's data.** DHCP leases, host entries and router logs describe other people's devices. The router owner consents, not those people. Personal class with an Off default for devices enrolled by someone else limits this; it does not remove it.
- **Log path matching** must resolve symlinks and `..` before matching, and re-check when files rotate; a mistake exposes files the owner did not allow (#36, #27 should test it).
- **"Hidden by owner" reveals that a field exists and is off.** This is accepted as low risk and is useful to administrators.
- **UCI as the policy store on OpenWrt** was not built or tested here; #14 and #27 confirm it fits.
- **Approvals through the hub** could be forged by a compromised hub. Owner approvals signed with a key the owner holds would close it; recorded as later hardening with ADR-009's end-to-end signed commands.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Owner policy on the hub only | Simplest, but a compromised hub could widen sharing and run any capability, which ADR-009 rules out |
| Device config file only | Strong, but every sharing change on a headless device needs root and a file edit, against the design's per-device Permissions tab |
| Hub filters data after the agent sends everything | The data still leaves the device and sits in buffers and logs; off must mean not collected |
| Administrators may view or override unshared fields | Contradicts the owner's control promised in the requirements |
| Category switches only (all Network, all Logs) | The requirements ask for a control per field; categories only group the list |
| Per-person or per-group viewers per field | The owner decided the four access levels are the whole model |
| Read Only fixed for the device's life (re-enroll to change) | Safe but heavy; root on the device plus an audited administrator action gives the same guarantee |
| Default all fields On, owners opt out | Breaks R11 for location and over-shares logs and leases on devices the administrator does not own |
| Keep history after a field is turned off | Surprises an owner who stopped sharing; offered as an alternative to the owner |
| Ask Owner button on refused changes | More flow to build; offered as an alternative to the owner |
| Owners send commands to their own devices through the hub | Not needed in the first release: an owner with root changes the device locally; can be added with a new role check later |

## References

- Issue #21, and the issues that build on it: #7, #8, #25, #36, #51, #26, #27, #30, #35
- [Product requirements](../product/requirements.md) and [coverage](../product/coverage.md): R10, R11, R19 to R23, R30, R62
- [ADR-005](./005-authentication-with-rsauth.md), [ADR-008](./008-agent-transport-and-wire-protocol.md), [ADR-009](./009-device-enrollment-identity-and-trust.md)
- UI design and its notes in #10 (Permissions and Activity boards)
