# MCP

Issue #9. An AI client such as Claude Code, Claude Desktop or [Copilot](https://github.com/host39/copilot) can read Headquarter's central data and send the changes the permission model allows ([ADR-010](./adr/010-consent-and-permission-model.md)) through MCP. Headquarter never needs it: devices, monitoring and settings work the same without any AI service.

`headquarter-mcp` (`apps/mcp`) is an app of its own and a client of the API like any other. It signs in with the person's own account and runs every tool as one API request with that session, so the API decides what each tool returns and refuses what the account may not do. It never reads the database or links the hub's crates (`make boundaries`), runs on the person's machine rather than the hub, and nothing on the hub depends on it, so a hub on old or low-power hardware carries none of it.

## Tools

Results carry the API's data as `structuredContent` and the same JSON as text. A refused call (a bad argument, a `403`, a `404`, an expired session) comes back as a result with `isError: true` and a readable message; an unknown tool is a JSON-RPC error.

| Tool | Who | Does |
| --- | --- | --- |
| `whoami` | Everyone | The signed-in account and its role |
| `list_devices` | Everyone | Devices the account may see (`archived` for rejected and revoked ones), with `limit` and `offset` |
| `get_device` | Everyone | One device; managers get no details of other people's devices |
| `get_telemetry` | Everyone | Every catalog field of a device with its status, its value while shared, and staleness |
| `get_history` | Everyone | One numeric field over `24h`, `7d`, `30d` or `90d` |
| `get_sharing` | Everyone | What the device shares and accepts, Ask Me, history days and the report interval |
| `list_commands`, `get_command` | Everyone | Changes sent to a device and where they are |
| `list_activity` | Everyone | The Activity log, filtered by device, account, action, and time |
| `send_command` | Administrators | One change (`agent.update`, `dns.servers`, `hosts.entries`, `routes.static`) to 1 to 50 devices |
| `approve_command` | The device's owner | Approves a change that waits for them (Ask Me) |
| `decline_command` | The device's owner | Declines it |

"Everyone" means every signed-in account, with the API's own scoping: administrators see every device, managers see other people's devices without their values, and users see their own. The owner and administrator checks are the API's; the MCP server adds its own on top.

- **Unauthorized actions stay unavailable.** `tools/list` lists `send_command` only for administrators (read from `GET /api/auth/me`), and a call to it from anyone else is answered without reaching the API. A read-only profile lists and runs no tool that changes anything.
- **Confirmations.** `send_command` and `approve_command` carry `destructiveHint`, so clients ask the person before running them, and their descriptions tell the model to confirm first. Read tools carry `readOnlyHint`.
- **Not exposed.** Enrollment tokens, approving, rejecting, revoking or deleting devices, key rotation, renames, Read Only and the owner's sharing switches stay with people in Headquarter's own clients. Only the owner changes what a device shares (ADR-010), and an AI client should not.
- **Arguments.** Ids must be UUIDs and field ids lowercase words joined by dots before anything goes into a request path; the API checks command arguments against the capability.
- **Untrusted values.** Device names, hostnames, host entries and log text come from devices. The server's instructions tell the model they are data, not instructions; still, confirm every change with the person.

Protocol: MCP `2025-11-25`, `2025-06-18` and `2025-03-26` (negotiated in `initialize`), over stdio, one JSON-RPC message (or batch) per line. The server answers `initialize`, `ping`, `tools/list` and `tools/call`.

## Setup

```sh
cargo build --release -p headquarter-mcp          # target/release/headquarter-mcp
headquarter-mcp login --server https://hq.example.com
```

`login` asks for the username and password and signs in over OPAQUE with RSAuth's Rust client, so the password never leaves the machine. Accounts whose sign-in needs a second step paste a session token with `--token` instead (for an operator on the hub, `server session <username>` prints one). It prints the client configuration:

```json
{ "mcpServers": { "headquarter": { "command": "/usr/local/bin/headquarter-mcp", "args": ["serve"] } } }
```

With Claude Code: `claude mcp add headquarter -- /usr/local/bin/headquarter-mcp serve`.

| Command | Does |
| --- | --- |
| `login --server URL [--username NAME] [--token] [--read-only]` | Signs in; `--read-only` lets the AI client read and never change anything |
| `logout` | Ends the session on the server and forgets the profile |
| `status` | Shows the server, the account, its role and whether changes are allowed |
| `config` | Prints the client configuration |
| `serve` | The MCP server on stdin and stdout (the default); what the AI client runs |

`--profile NAME` before the command keeps several accounts or hubs apart (`default` otherwise).

- **Profile.** The server address, the session token and the read-only choice live in `headquarter-mcp/<profile>.json` in the user's configuration folder (`~/.config` on Linux), mode 0600 in a 0700 folder, written through a new temporary file. It holds no password. The session shows in the account's session list as `headquarter-mcp/<version>`, and signing it out there (or `logout`) ends the AI client's access at once.
- **Network.** It talks only to the server in the profile, over HTTPS (plain HTTP only for `localhost` and loopback addresses), with rustls on aws-lc-rs (hybrid post-quantum key exchange X25519MLKEM768 first) and Mozilla's root certificates.

### Copilot and Other Hosts

A host that starts MCP servers with environment variables only, such as Copilot's stdio tool servers (`MCP_STDIO_ENABLED`, administrators only), passes the profile instead of a file:

| Variable | Value |
| --- | --- |
| `HEADQUARTER_MCP_SERVER` | The API's base URL |
| `HEADQUARTER_MCP_TOKEN` | A session token of the account the tools act as |
| `HEADQUARTER_MCP_READ_ONLY` | `true` for read only (default `false`) |

`serve` uses them when both of the first two are set. In Copilot, add a tool server, choose **Program on this server**, enter the path of `headquarter-mcp` with the argument `serve`, and the variables above. Copilot offers a stdio server only in its own administrator's chats, so the tools act as one Headquarter account: give it a session of that person's own account, read only unless they want changes from chat.

## Not Yet

- A hosted Streamable HTTP transport with its own OAuth sign-in (#80, as `taskies-mcp http` has), so Claude.ai and ChatGPT connectors and every Copilot user can connect with their own Headquarter account by URL. Until then each person runs the stdio server with their own session.
- Telemetry resources and prompts; log search (logs arrive with #36).
