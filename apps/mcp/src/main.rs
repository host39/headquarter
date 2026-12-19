//! `headquarter-mcp`: see the library docs and `docs/mcp.md`.

use std::process::ExitCode;

use headquarter_mcp::commands::{self, Login, say};
use headquarter_mcp::{Bridge, McpError, McpResult, Store};

const USAGE: &str = "\
headquarter-mcp: Headquarter's device, telemetry and command tools for AI clients.

Usage:
  headquarter-mcp [--profile NAME] login --server URL [--username NAME] [--token] [--read-only]
  headquarter-mcp [--profile NAME] logout
  headquarter-mcp [--profile NAME] status
  headquarter-mcp [--profile NAME] config
  headquarter-mcp [--profile NAME] serve      (what the AI client runs; the default)

login signs in with your Headquarter password (or a pasted session token with --token) and
saves the session in a file only you can read. --read-only lets the AI client read and never
change anything. The tools see and do exactly what your account may.

serve reads the profile from HEADQUARTER_MCP_SERVER and HEADQUARTER_MCP_TOKEN instead when both
are set (HEADQUARTER_MCP_READ_ONLY=true for read only), for hosts that start it with environment
variables only, such as Copilot's stdio tool servers.";

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(tracing::Level::WARN)
        .init();
    match run(std::env::args().skip(1).collect()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            say(&error.to_string());
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Vec<String>) -> McpResult<()> {
    let mut args = args.into_iter().peekable();
    let mut profile = "default".to_owned();
    if args.peek().map(String::as_str) == Some("--profile") {
        args.next();
        profile = args
            .next()
            .ok_or_else(|| McpError::Usage("--profile needs a name.".into()))?;
    }
    let command = args.next().unwrap_or_else(|| "serve".into());
    let rest: Vec<String> = args.collect();
    let flag = |name: &str| rest.iter().any(|arg| arg == name);
    let value = |name: &str| {
        rest.iter()
            .position(|arg| arg == name)
            .and_then(|index| rest.get(index + 1))
            .cloned()
    };
    let store = || Store::open(&profile);
    match command.as_str() {
        "login" => {
            let server = value("--server")
                .ok_or_else(|| McpError::Usage("login needs --server URL.".into()))?;
            let options = Login {
                server,
                username: value("--username"),
                token: flag("--token"),
                read_only: flag("--read-only"),
            };
            commands::login(&store()?, &profile, options).await
        }
        "logout" => commands::logout(&store()?).await,
        "status" => commands::status(&store()?).await,
        "config" => {
            say(&commands::config(&profile));
            Ok(())
        }
        "serve" => {
            let store = match Store::environment()? {
                Some(store) => store,
                None => store()?,
            };
            Bridge::new(store).run().await
        }
        "help" | "--help" | "-h" => {
            say(USAGE);
            Ok(())
        }
        other => Err(McpError::Usage(format!(
            "Unknown command '{other}'.\n\n{USAGE}"
        ))),
    }
}
