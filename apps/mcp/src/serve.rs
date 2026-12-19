//! The MCP server on stdin and stdout: one JSON-RPC message per line (MCP's stdio transport).
//!
//! Each tool call becomes one API request with the profile's session, so the API scopes every
//! read to the caller and refuses what the caller may not do. Tools the connection may not run
//! (changes on a read-only profile, `send_command` for anyone but administrators) are neither
//! listed nor sent.

use hyper::Method;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::client::Server;
use crate::error::{McpError, McpResult};
use crate::profile::{Profile, Store};
use crate::rpc::{self, Outcome, Step};
use crate::tools::{self, Access, Need};

pub struct Bridge {
    store: Store,
    /// The client of the profile's server, kept while the profile names the same one.
    server: Option<Server>,
}

impl Bridge {
    pub fn new(store: Store) -> Self {
        Self {
            store,
            server: None,
        }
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
        let access = match rpc::method(&message) {
            Some("tools/list") => self.access(true).await.unwrap_or_default(),
            Some("tools/call") => {
                let name = message["params"]["name"].as_str().unwrap_or_default();
                let administrator = tools::tools()
                    .iter()
                    .any(|tool| tool.name == name && tool.need == Need::Administrator);
                match self.access(administrator).await {
                    Ok(access) => access,
                    Err(error) => {
                        let id = message.get("id").cloned()?;
                        return Some(rpc::answer(id, Outcome::Refused(error.to_string())));
                    }
                }
            }
            _ => Access::default(),
        };
        let call = match rpc::handle(message, access) {
            Step::Silent => return None,
            Step::Answer(answer) => return Some(answer),
            Step::Call(call) => call,
        };
        let outcome = match self.tool(&call).await {
            Ok(data) => Outcome::Done(data),
            Err(error) => Outcome::Refused(error.to_string()),
        };
        Some(rpc::answer(call.id, outcome))
    }

    /// What this connection may do: read-only from the profile, and, when `role` is set, whether
    /// the account is an administrator (`GET /api/auth/me`). Without a profile everything but
    /// the administrators' tools is listed, and every call answers that nobody is signed in.
    async fn access(&mut self, role: bool) -> McpResult<Access> {
        let Some(profile) = self.store.load()? else {
            return Ok(Access::default());
        };
        let mut access = Access {
            read_only: profile.read_only,
            administrator: false,
        };
        if role && !profile.read_only {
            let me = self
                .server(&profile)?
                .send(Method::GET, "api/auth/me", &[], Some(&profile.token), None)
                .await?;
            if !me.ok() {
                return Err(me.error());
            }
            access.administrator = me.body["data"]["role"] == "administrator";
        }
        Ok(access)
    }

    /// Runs a tool for the signed-in account and returns the API's data.
    async fn tool(&mut self, call: &rpc::Call) -> McpResult<Value> {
        let profile = self.store.load()?.ok_or(McpError::SignedOut)?;
        let request = tools::request(&call.name, &call.arguments)?
            .ok_or_else(|| McpError::Usage(format!("Unknown tool: {}.", call.name)))?;
        let answer = self
            .server(&profile)?
            .send(
                request.method,
                &request.path,
                &request.query,
                Some(&profile.token),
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
