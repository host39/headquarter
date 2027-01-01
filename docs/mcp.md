# MCP

Issue #9. An AI client such as Claude Code, Claude Desktop or [Copilot](https://github.com/host39/copilot) can read Headquarter's central data and send the changes the permission model allows ([ADR-010](./adr/010-consent-and-permission-model.md)) through MCP. Headquarter never needs it: devices, monitoring and settings work the same without any AI service.

`headquarter-mcp` (`apps/mcp`) is an app of its own and a client of the API like any other. It signs in with the person's own account and runs every tool as one API request with that session, so the API decides what each tool returns and refuses what the account may not do. It never reads the database or links the hub's crates (`pnpm boundaries`), and nothing on the hub depends on it, so a hub on old or low-power hardware carries none of it.

| Transport | Where it runs | For |
| --- | --- | --- |
| [Stdio](#setup) (`serve`) | On the person's machine, started by the AI client | Claude Code, Claude Desktop and other local clients; one account per profile |
| [HTTP](#http) (`http`) | As its own process beside the hub or on any machine that reaches the API, never in the hub's image or default compose | Claude.ai and ChatGPT custom connectors, Copilot and Claude Code by URL; many people at once, each with their own account |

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
| `app_logs` | Administrators | Recent lines of the containers an app runs in, by app key, with time range, minimum level, search and limit; also on a read-only connection |
| `send_command` | Administrators | One change (`agent.update`, `dns.servers`, `hosts.entries`, `routes.static`, `tailnet.refresh`) to 1 to 50 devices |
| `decline_command` | The device's owner | Declines a change awaiting owner approval |

"Everyone" means every signed-in account, with the API's own scoping: administrators see every device, managers see other people's devices without their values, and users see their own. The owner and administrator checks are the API's; the MCP server adds its own on top.

- **Unauthorized actions stay unavailable.** `tools/list` lists `send_command` and `app_logs` only for administrators (from the account’s current role), and a call to them from anyone else is answered without reaching the API. A read-only profile lists and runs no tool that changes anything; `app_logs` only reads, so it stays.
- **Confirmations.** `send_command` carries `destructiveHint`, so clients ask the person before running it. The device owner approves Ask Me requests in the portal. Read tools carry `readOnlyHint`.
- **Not exposed.** Enrollment tokens, approving, rejecting, revoking or deleting devices, key rotation, renames, Read Only and the owner's sharing switches stay with people in Headquarter's own clients. Only the owner changes what a device shares (ADR-010), and an AI client should not.
- **Arguments.** Ids must be UUIDs and field ids lowercase words joined by dots before anything goes into a request path; the API checks command arguments against the capability.
- **Untrusted values.** Device names, hostnames, host entries and log text come from devices. The server's instructions tell the model they are data, not instructions; still, confirm every change with the person.

Protocol: MCP `2025-11-25`, `2025-06-18` and `2025-03-26` (negotiated in `initialize`), over stdio (one JSON-RPC message or batch per line) or Streamable HTTP. The server answers `initialize`, `ping`, `tools/list` and `tools/call`.

## Setup

```sh
cargo build --release -p headquarter-mcp          # target/release/headquarter-mcp
headquarter-mcp login --server https://hq.example.com
```

`login` asks for the username and password and signs in over OPAQUE with RSAuth's Rust client, so the password never leaves the machine. For an enrolled account, it then prompts for an authenticator or recovery code. Complete first authenticator enrollment in the Headquarter portal. To use an existing session token, choose `--token`. After sign-in, the command prints the client configuration:

```json
{ "mcpServers": { "headquarter": { "command": "/usr/local/bin/headquarter-mcp", "args": ["serve"] } } }
```

With Claude Code: `claude mcp add headquarter -- /usr/local/bin/headquarter-mcp serve`.

| Command | Does |
| --- | --- |
| `login --server URL [--username NAME] [--token] [--read-only]` | Signs in; `--read-only` lets the AI client read and never change anything |
| `logout` | Revokes the credential on the server and forgets the profile |
| `status` | Shows the server, the account, its role and whether changes are allowed |
| `config` | Prints the client configuration |
| `serve` | The MCP server on stdin and stdout (the default); what the AI client runs |
| `http` | The [HTTP](#http) transport, for a server operator |

`--profile NAME` before the command keeps several accounts or hubs apart (`default` otherwise).

- **Profile.** The server address, the credential and the read-only choice live in `headquarter-mcp/<profile>.json` in the user's configuration folder (`~/.config` on Linux), mode 0600 in a 0700 folder, written through a new temporary file. It holds no password. A session that allows changes appears as `headquarter-mcp/<version>` in the account’s session list. Its owner can end it there or run `logout`.
- **Network.** It talks only to the server in the profile, over HTTPS (plain HTTP only for `localhost` and loopback addresses), with rustls on aws-lc-rs (hybrid post-quantum key exchange X25519MLKEM768 first) and Mozilla's root certificates.

### Copilot and Other Hosts

A host that starts MCP servers with environment variables only, such as Copilot's stdio tool servers (`MCP_STDIO_ENABLED`, administrators only), passes the profile instead of a file:

| Variable | Value |
| --- | --- |
| `HEADQUARTER_MCP_SERVER` | The API's base URL |
| `HEADQUARTER_MCP_TOKEN` | An RSAuth read credential for read-only mode, or a session token for full access |
| `HEADQUARTER_MCP_READ_ONLY` | `true` for read only (default `false`) |

`serve` uses them when both of the first two are set. In Copilot, add a tool server, choose **Program on this server**, enter the path of `headquarter-mcp` with the argument `serve`, and the variables above. Copilot offers a stdio server only in its own administrator's chats, so the tools act as one Headquarter account: give it a read credential of that person’s account for read-only mode. For every Copilot user with their own account, add the [HTTP](#http) transport by its URL instead.

## HTTP

`headquarter-mcp http` serves the same tools over MCP's Streamable HTTP for many people at once. It runs as its own process on any machine that reaches the API (beside the hub, or apart from it) and calls the API with each person’s own RSAuth credential; it holds no account of its own, no database, and nothing on disk. It is its own OAuth authorization server, so Claude.ai and ChatGPT custom connectors, Copilot and Claude Code can add it by its URL alone. It is optional and stays out of the hub's image and the default compose: build it with `cargo build --release -p headquarter-mcp` and run it under the operator's own service manager or container, behind the reverse proxy that serves the hub.

| Item | Value |
| --- | --- |
| URL | `POST /mcp` at the public address (`--url`), for example `https://mcp.hq.example.com/mcp`, behind a reverse proxy with TLS |
| Transport | MCP Streamable HTTP, one JSON-RPC message (or a batch of at most 20) per POST, answered with one JSON object; notifications get `202` |
| Auth | `Authorization: Bearer <access token>` from its own [sign-in](#sign-in); `401` with `WWW-Authenticate: Bearer resource_metadata="<url>/.well-known/oauth-protected-resource/mcp"` without a valid one |
| Other methods | `405`: there is no GET stream and no MCP session, so a request never depends on an earlier one |
| Origin | A request to `/mcp` with an `Origin` header is refused (`403`) unless the origin is listed, so web pages cannot reach it through a person's browser |

| Option | Environment | Default |
| --- | --- | --- |
| `--server URL` | `HEADQUARTER_MCP_SERVER` | Required: the API's base URL |
| `--url URL` | `HEADQUARTER_MCP_URL` | Required: the address AI clients reach this server at, `https://` at the root of its host (`http://` only for `localhost`); the OAuth issuer |
| `--hub-url URL` | `HEADQUARTER_MCP_HUB_URL` | The origin of `--server`. Set it to the hub's `AUTH_PUBLIC_URL` when `--server` is an internal address: a password sign-in is made for the address people open the hub at, and the hub refuses any other |
| `--listen ADDRESS` | `HEADQUARTER_MCP_LISTEN` | `127.0.0.1:3100` |
| `--allow-http` | `HEADQUARTER_MCP_ALLOW_HTTP=true` | Off: plain `http://` to the API only on `localhost`; on, also to an API on a private network, such as the hub's container on the same compose network |
| `--origin ORIGIN` (repeatable) | `HEADQUARTER_MCP_ORIGINS` (comma-separated) | None |
| `--trusted-proxy ADDRESS` (repeatable) | `HEADQUARTER_MCP_TRUSTED_PROXIES` (comma-separated) | None: the IP address of the reverse proxy in front, whose `X-Forwarded-For` names the visitor |

Each visitor has 10 wrong sign-ins in 15 minutes (an IPv6 /56 counts as one). Name the reverse proxy in `--trusted-proxy` and have it set `X-Forwarded-For`, or all visitors count as one; with an `https://` URL and a loopback `--listen` the server does not start without it. The server passes the visitor's address to the hub; add this server's address to the hub's `AUTH_TRUSTED_PROXIES`, so that the hub's limits count per visitor too and a stranger cannot use up what it allows this server.

Enable `AUTH_READ_CREDENTIALS=true` on the Headquarter API to allow read-only connections. General personal access token issuance can stay disabled. A read-only sign-in issues a one-day credential and ends the temporary interactive session before storing the credential. If you use `login --token --read-only`, the supplied session also ends. Re-sign in to renew the read credential.

Use a read credential with `serve --read-only` or `HEADQUARTER_MCP_READ_ONLY=true`. In hosted HTTP mode the environment setting applies to every connection. To replace a read-only profile from an earlier version, run `logout` to end its old session and sign in again. `logout` attempts to revoke the active credential and keeps the profile if it encounters a network or server error.

### Sign-In

MCP's authorization flow ([MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)): OAuth 2.1 with discovery, dynamic client registration and PKCE, served by `headquarter-mcp` itself (`apps/mcp/src/oauth.rs`, `http.rs`), the same flow as `taskies-mcp http`. RSAuth is used as it is.

| Route | Does |
| --- | --- |
| `GET /.well-known/oauth-protected-resource` (and `/mcp` after it) | Protected resource metadata (RFC 9728): the resource `<url>/mcp` and its authorization server `<url>` |
| `GET /.well-known/oauth-authorization-server` | Authorization server metadata (RFC 8414): `code` only, PKCE `S256` only, public clients only (`none`), the `iss` parameter (RFC 9207) |
| `POST /register` | Dynamic client registration (RFC 7591), open to every client. Redirect URIs must be `https`, or `http` on a loopback address (any port, RFC 8252); at most 5. The client id is the registration itself, encoded, so clients stay registered across restarts with nothing stored |
| `GET /authorize` | The sign-in page, after checking the client, the redirect URI, PKCE and `resource` (RFC 8707). Every refused request gets an error page, never a redirect, since anyone can register a client with any redirect URI |
| `POST /authorize` | The page's form: signs in and redirects (`303`) to the client with `code`, `state` and `iss` |
| `POST /token` | `authorization_code` with `code_verifier`, and `refresh_token`, which first checks the credential with the API. Access tokens last an hour, and a grant holds one at a time; refresh tokens rotate on every use. A spent code or refresh token that comes back after 10 seconds ends the connection and revokes its credential |

The sign-in page asks for the Headquarter username and password, names the client and the host the code goes to, offers **Read only**, and says that the server receives the password and the server keeps the credential while the person is connected. It is one HTML page with its style inline, no scripts and nothing from another host, under a Content Security Policy of that style's hash, `frame-ancestors 'none'` and `X-Frame-Options: DENY`; the form only accepts posts from its own origin.

On submit `headquarter-mcp` signs in to the API over OPAQUE with RSAuth's client (the key stretching runs on this machine, at most two sign-ins at a time; others wait up to 20 seconds, then get "busy, try again"). An ordinary connection keeps its RSAuth session in memory. A read-only connection exchanges that session for a one-day read credential and ends the session. The hosted server keeps the read credential in memory. The code it sends back is good for one exchange within 60 seconds.

Each connection acts as the account that signed in: each tool call uses the account’s current permissions. Read-only grants use dedicated `GET /api/mcp/v1/*` endpoints. Headquarter’s session-only endpoints reject the read credential.

A grant ends, and its tokens stop working at once, when:

- **The credential is revoked or expires** in Headquarter (signing it out, a password change). The next request (`401`) or refresh (`invalid_grant`) finds out, and the client starts the sign-in again.
- **`headquarter-mcp` restarts**: grants live in memory only, so people sign in again.
- It is unused for 30 days, or the same account signs in an eleventh time (each account keeps its 10 most recently used grants, and the older credentials are revoked). One server holds at most 1,024 grants across everyone; past that, the page says it is full. A code that is never exchanged expires after 60 seconds and its credential is revoked.

For an account with two-factor sign-in, use the [stdio](#setup) transport and run `headquarter-mcp login` in a terminal on your own machine.

## Not Yet

- A second sign-in step and OpenID Connect on the HTTP sign-in page, as in Taskies.
- Telemetry resources and prompts; log search (logs arrive with #36).
