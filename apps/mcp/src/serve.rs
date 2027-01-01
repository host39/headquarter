//! The MCP server on stdin and stdout: one JSON-RPC message per line (MCP's stdio transport),
//! and [`respond`], the answer to one message that the HTTP transport shares.
//!
//! Each tool call becomes one API request with the account's session, so the API scopes every
//! read to the caller and refuses what the caller may not do. Tools the connection may not run
//! (changes on a read-only connection, `send_command` for anyone but administrators) are neither
//! listed nor sent.

use hyper::Method;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::client::Server;
use crate::error::{McpError, McpResult};
use crate::profile::{Profile, Store};
use crate::rpc::{self, Outcome, Step};
use crate::signin;
use crate::tools::{self, Access};

pub struct Bridge {
    store: Store,
    /// The client of the profile's server, kept while the profile names the same one.
    server: Option<Server>,
    /// Read only asked for when it started, whatever the profile says.
    read_only: bool,
}

impl Bridge {
    pub fn new(store: Store) -> Self {
        Self {
            store,
            server: None,
            read_only: false,
        }
    }

    /// Read only also when the profile allows changes.
    #[must_use]
    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        if let Store::Environment {
            read_only: mode, ..
        } = &mut self.store
        {
            *mode |= read_only;
        }
        self
    }

    /// Serves stdin until it closes.
    pub async fn run(mut self) -> McpResult<()> {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        let mut stdout = tokio::io::stdout();
        let failed = |error: std::io::Error| McpError::Internal(error.to_string());
        while let Some(line) = lines.next_line().await.map_err(failed)? {
            if line.trim().is_empty() {
                continue;
            }
            if let Some(answer) = self.line(&line).await {
                let mut text = answer.to_string();
                text.push('\n');
                stdout.write_all(text.as_bytes()).await.map_err(failed)?;
                stdout.flush().await.map_err(failed)?;
            }
        }
        Ok(())
    }

    /// The answer to one line, if any.
    pub async fn line(&mut self, line: &str) -> Option<Value> {
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            return Some(rpc::unparsable());
        };
        match message {
            Value::Array(batch) => {
                let mut answers = Vec::new();
                for message in batch {
                    if let Some(answer) = self.message(message).await {
                        answers.push(answer);
                    }
                }
                (!answers.is_empty()).then_some(Value::Array(answers))
            }
            message => self.message(message).await,
        }
    }

    async fn message(&mut self, message: Value) -> Option<Value> {
        let profile = match self.store.load() {
            Ok(Some(profile)) => profile,
            Ok(None) => return stranded(message, McpError::SignedOut),
            Err(error) => return stranded(message, error),
        };
        let read_only = self.read_only || profile.read_only || profile.delegated;
        if read_only && !profile.delegated {
            return stranded(
                message,
                McpError::Usage(
                    "Run `headquarter-mcp login --read-only` to get a read credential.".into(),
                ),
            );
        }
        let server = match self.server(&profile) {
            Ok(server) => server,
            Err(error) => return stranded(message, error),
        };
        match respond(server, &profile.token, read_only, message.clone()).await {
            Ok(answer) => answer,
            Err(error) => stranded(message, error),
        }
    }

    /// The client of the profile's server.
    fn server(&mut self, profile: &Profile) -> McpResult<&Server> {
        let same = self
            .server
            .as_ref()
            .is_some_and(|server| server.base() == profile.server.trim_end_matches('/'));
        if !same {
            self.server = Some(Server::new(&profile.server)?);
        }
        self.server
            .as_ref()
            .ok_or_else(|| McpError::Internal("no server client".into()))
    }
}

/// Answers one JSON-RPC message (not a batch) for the account of the session `token`, with the
/// API at `server`; `None` for notifications and responses. Tool calls run as one API request
/// each. An expired or revoked session comes back as [`McpError::Expired`], for the transport to
/// answer in its own way; every other failure becomes a tool result with `isError`.
pub async fn respond(
    server: &Server,
    token: &str,
    read_only: bool,
    message: Value,
) -> McpResult<Option<Value>> {
    let access = match rpc::method(&message) {
        Some("tools/list") => match access(server, token, read_only, true).await {
            Err(McpError::Expired) => return Err(McpError::Expired),
            other => other.unwrap_or(Access {
                read_only,
                administrator: false,
            }),
        },
        Some("tools/call") => {
            let name = message["params"]["name"].as_str().unwrap_or_default();
            let administrator = tools::tools()
                .iter()
                .any(|tool| tool.name == name && tool.need.administrator());
            match access(server, token, read_only, administrator).await {
                Ok(access) => access,
                Err(McpError::Expired) => return Err(McpError::Expired),
                Err(error) => {
                    let Some(id) = message.get("id").cloned() else {
                        return Ok(None);
                    };
                    return Ok(Some(rpc::answer(id, Outcome::Refused(error.to_string()))));
                }
            }
        }
        _ => Access {
            read_only,
            administrator: false,
        },
    };
    let call = match rpc::handle(message, access) {
        Step::Silent => return Ok(None),
        Step::Answer(answer) => return Ok(Some(answer)),
        Step::Call(call) => call,
    };
    let outcome = match tool(server, token, read_only, &call).await {
        Ok(data) => Outcome::Done(data),
        Err(McpError::Expired) => return Err(McpError::Expired),
        Err(error) => Outcome::Refused(error.to_string()),
    };
    Ok(Some(rpc::answer(call.id, outcome)))
}

/// The answer to a message when the account cannot be reached (`error`): a tool call is refused
/// with the reason, and the rest is answered as for a connection that may only read.
fn stranded(message: Value, error: McpError) -> Option<Value> {
    if rpc::method(&message) == Some("tools/call") {
        let id = message.get("id").cloned()?;
        return Some(rpc::answer(id, Outcome::Refused(error.to_string())));
    }
    match rpc::handle(
        message,
        Access {
            read_only: true,
            administrator: false,
        },
    ) {
        Step::Answer(answer) => Some(answer),
        Step::Silent | Step::Call(_) => None,
    }
}

/// What a connection may do: `read_only` as given, and, when `role` is set, whether the account
/// is an administrator (`GET /api/auth/me`): read-only connections still list `app_logs` for one.
async fn access(server: &Server, token: &str, read_only: bool, role: bool) -> McpResult<Access> {
    let mut access = Access {
        read_only,
        administrator: false,
    };
    if role {
        let me = signin::account(server, token, read_only).await?;
        if !me.ok() {
            return Err(me.error());
        }
        access.administrator = me.body["data"]["role"] == "administrator";
    }
    Ok(access)
}

/// Runs a tool for the account of `token` and returns the API's data.
async fn tool(server: &Server, token: &str, read_only: bool, call: &rpc::Call) -> McpResult<Value> {
    let request = tools::request(&call.name, &call.arguments)?
        .ok_or_else(|| McpError::Usage(format!("Unknown tool: {}.", call.name)))?;
    let path = if call.name == "whoami" {
        signin::account_path(read_only).to_owned()
    } else if read_only {
        let path = request
            .path
            .strip_prefix("api/v1/")
            .filter(|_| request.method == Method::GET)
            .ok_or_else(|| McpError::Refused("This connection only supports reads.".into()))?;
        format!("api/mcp/v1/{path}")
    } else {
        request.path
    };
    let answer = server
        .send(
            request.method,
            &path,
            &request.query,
            Some(token),
            request.body.as_ref(),
        )
        .await?;
    if !answer.ok() {
        if answer.status >= 500 {
            tracing::warn!(tool = %call.name, status = answer.status, "mcp.tool.failed");
        }
        return Err(answer.error());
    }
    let mut body = answer.body;
    Ok(match body.get_mut("data") {
        Some(data) => data.take(),
        None => body,
    })
}
