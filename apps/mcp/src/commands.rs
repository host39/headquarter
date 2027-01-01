//! The terminal commands: sign in, sign out, status and the client configuration. Secrets are
//! read from the terminal without echo and never printed.

use std::io::{BufRead, Write};

use zeroize::Zeroizing;

use crate::client::{AGENT, Server};
use crate::error::{McpError, McpResult};
use crate::profile::{Profile, Store};
use crate::signin;

/// Options of `login`.
pub struct Login {
    pub server: String,
    pub username: Option<String>,
    /// Paste an existing session token instead of signing in with a password.
    pub token: bool,
    /// The AI client may only read.
    pub read_only: bool,
}

/// Writes a line for the person on stderr (stdout belongs to MCP).
pub fn say(text: &str) {
    let mut stderr = std::io::stderr();
    let _ = writeln!(stderr, "{text}");
}

fn ask(prompt: &str) -> McpResult<String> {
    let mut stderr = std::io::stderr();
    let _ = write!(stderr, "{prompt}");
    let _ = stderr.flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|error| McpError::Usage(error.to_string()))?;
    Ok(line.trim().to_owned())
}

fn secret(prompt: &str) -> McpResult<Zeroizing<String>> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|error| McpError::Usage(format!("Could not read from the terminal: {error}")))
}

pub async fn login(store: &Store, name: &str, options: Login) -> McpResult<()> {
    let server = Server::new(&options.server)?;
    let token = if options.token {
        secret("Session token: ")?
    } else {
        let username = match options.username {
            Some(username) => username,
            None => ask("Username: ")?,
        };
        let password = secret("Password: ")?;
        let step = signin::password_step(&server, &username, &password, AGENT, None).await?;
        drop(password);
        match step {
            signin::PasswordStep::Session(token) => token,
            signin::PasswordStep::Code(challenge) => {
                let code = secret("Authenticator or recovery code: ")?;
                signin::verify_code(&server, &challenge, &code, AGENT).await?
            }
            signin::PasswordStep::Portal => return Err(McpError::Usage(
                "In the Headquarter portal, set up an authenticator or generate recovery codes in Account Settings, then sign in here again."
                    .into(),
            )),
        }
    };
    let token = if options.read_only {
        signin::read_credential(&server, &token, "Headquarter MCP").await?
    } else {
        token
    };
    let verified = signin::account(&server, &token, options.read_only)
        .await
        .and_then(|answer| {
            if answer.ok() {
                Ok(answer)
            } else {
                Err(answer.error())
            }
        });
    let result = verified.and_then(|me| {
        let old = store.load()?;
        store.save(&Profile {
            server: server.base().to_owned(),
            token: token.to_string(),
            read_only: options.read_only,
            delegated: options.read_only,
        })?;
        Ok((me, old))
    });
    let (me, old) = match result {
        Ok(result) => result,
        Err(error) => {
            if options.read_only || !options.token {
                let _ = signin::end_credential(&server, &token, options.read_only).await;
            }
            return Err(error);
        }
    };
    if let Some(old) = old.filter(|old| old.token != *token)
        && signin::end_credential(&Server::new(&old.server)?, &old.token, old.delegated)
            .await
            .is_err()
    {
        say(
            "The earlier credential could not be ended. Revoke it in Headquarter if it is still active.",
        );
    }
    say(&format!(
        "Signed in as {} ({}){}.",
        me.body["data"]["username"].as_str().unwrap_or("?"),
        me.body["data"]["role"].as_str().unwrap_or("?"),
        if options.read_only { ", read only" } else { "" },
    ));
    say("Add this MCP server to your AI client:");
    say(&config(name));
    Ok(())
}

/// Ends the session on the server and forgets the profile.
pub async fn logout(store: &Store) -> McpResult<()> {
    if let Some(profile) = store.load()? {
        // Kept on failure, so that a second try can still end the session.
        signin::end_credential(
            &Server::new(&profile.server)?,
            &profile.token,
            profile.delegated,
        )
        .await
        .map_err(|error| {
            McpError::Usage(format!(
                "Could not end the Headquarter credential: {error} Try signing out again."
            ))
        })?;
    }
    store.remove()?;
    say("Signed out.");
    Ok(())
}

pub async fn status(store: &Store) -> McpResult<()> {
    let profile = store.load()?.ok_or(McpError::SignedOut)?;
    let me = signin::account(
        &Server::new(&profile.server)?,
        &profile.token,
        profile.read_only,
    )
    .await?;
    if !me.ok() {
        return Err(me.error());
    }
    say(&format!(
        "Signed in to {} as {} ({}), {}.",
        profile.server,
        me.body["data"]["username"].as_str().unwrap_or("?"),
        me.body["data"]["role"].as_str().unwrap_or("?"),
        if profile.read_only {
            "read only"
        } else {
            "changes allowed"
        },
    ));
    Ok(())
}

/// The client configuration for profile `name`.
pub fn config(name: &str) -> String {
    let command = std::env::current_exe()
        .ok()
        .and_then(|path| path.to_str().map(str::to_owned))
        .unwrap_or_else(|| "headquarter-mcp".to_owned());
    let mut args = Vec::new();
    if name != "default" {
        args.extend(["--profile".to_owned(), name.to_owned()]);
    }
    args.push("serve".to_owned());
    serde_json::json!({ "mcpServers": { "headquarter": { "command": command, "args": args } } })
        .to_string()
}
