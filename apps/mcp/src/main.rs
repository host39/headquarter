//! `headquarter-mcp`: see the library docs and `docs/mcp.md`.

use std::process::ExitCode;

use std::net::SocketAddr;

use headquarter_mcp::commands::{self, Login, say};
use headquarter_mcp::profile::read_only_environment;
use headquarter_mcp::{Bridge, McpError, McpResult, Store, http};

/// Where `headquarter-mcp http` listens unless told otherwise.
const LISTEN: &str = "127.0.0.1:3100";

const USAGE: &str = "\
headquarter-mcp: Headquarter's device, telemetry and command tools for AI clients.

Usage:
  headquarter-mcp [--profile NAME] login --server URL [--username NAME] [--token] [--read-only]
  headquarter-mcp [--profile NAME] logout
  headquarter-mcp [--profile NAME] status
  headquarter-mcp [--profile NAME] config
  headquarter-mcp [--profile NAME] serve [--read-only]   (what the AI client runs; the default)
  headquarter-mcp http --server URL --url URL [--hub-url URL] [--listen ADDRESS] [--allow-http]
      [--origin ORIGIN]... [--trusted-proxy ADDRESS]...

login signs in with your Headquarter password (or a pasted session token with --token) and
saves the credential in a file only you can read. Read-only login ends the sign-in session
and saves a read credential. The hub needs AUTH_READ_CREDENTIALS=true. The tools see and do exactly what your account may.

serve reads the profile from HEADQUARTER_MCP_SERVER and HEADQUARTER_MCP_TOKEN instead when both
are set (HEADQUARTER_MCP_READ_ONLY=true for read only), for hosts that start it with environment
variables only, such as Copilot's stdio tool servers.

http serves MCP's Streamable HTTP transport with its own OAuth sign-in, for AI clients that
connect by URL; each person signs in with their own Headquarter account. --server is the API,
--url the https:// address clients reach this server at, --hub-url the address people open the hub
at (its AUTH_PUBLIC_URL) when --server is another one, --listen defaults to 127.0.0.1:3100.
Each option also reads HEADQUARTER_MCP_SERVER, HEADQUARTER_MCP_URL, HEADQUARTER_MCP_HUB_URL,
HEADQUARTER_MCP_LISTEN, HEADQUARTER_MCP_ALLOW_HTTP=true, HEADQUARTER_MCP_ORIGINS and HEADQUARTER_MCP_TRUSTED_PROXIES
(comma-separated).";

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The hosted server logs its sign-ins; the terminal commands and stdio only problems.
    let level = if args.iter().any(|arg| arg == "http") {
        tracing::Level::INFO
    } else {
        tracing::Level::WARN
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(level)
        .init();
    match run(args).await {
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
    known(&command, &rest)?;
    let flag = |name: &str| rest.iter().any(|arg| arg == name);
    let value = |name: &str| {
        rest.iter()
            .position(|arg| arg == name)
            .and_then(|index| rest.get(index + 1))
            .cloned()
    };
    let store = || Store::open(&profile);
    match command.as_str() {
        // No profile: every connection brings its own session.
        "http" => http::serve(hosting(&rest)?).await,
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
            // Read only from any source counts, also beside a saved sign-in.
            let read_only = flag("--read-only") || read_only_environment()?;
            Bridge::new(store).read_only(read_only).run().await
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

/// Refuses what a command does not take, so that a mistyped or misplaced switch is never
/// ignored.
fn known(command: &str, rest: &[String]) -> McpResult<()> {
    let (switches, options): (&[&str], &[&str]) = match command {
        "login" => (&["--token", "--read-only"], &["--server", "--username"]),
        "serve" => (&["--read-only"], &[]),
        "http" => (
            &["--allow-http"],
            &[
                "--server",
                "--url",
                "--hub-url",
                "--listen",
                "--origin",
                "--trusted-proxy",
            ],
        ),
        "logout" | "status" | "config" | "help" | "--help" | "-h" => (&[], &[]),
        // Named as unknown below.
        _ => return Ok(()),
    };
    let mut rest = rest.iter();
    while let Some(argument) = rest.next() {
        let taken = switches.contains(&argument.as_str())
            || (options.contains(&argument.as_str()) && rest.next().is_some());
        if !taken {
            return Err(McpError::Usage(format!(
                "'{command}' does not take '{argument}' here.\n\n{USAGE}"
            )));
        }
    }
    Ok(())
}

/// The options of `headquarter-mcp http`: flags first, then the environment.
fn hosting(rest: &[String]) -> McpResult<http::Options> {
    let value = |name: &str, variable: &str| {
        rest.iter()
            .position(|arg| arg == name)
            .and_then(|index| rest.get(index + 1))
            .cloned()
            .or_else(|| std::env::var(variable).ok())
            .filter(|value| !value.trim().is_empty())
    };
    let server = value("--server", "HEADQUARTER_MCP_SERVER").ok_or_else(|| {
        McpError::Usage("http needs --server URL (or HEADQUARTER_MCP_SERVER).".into())
    })?;
    let url = value("--url", "HEADQUARTER_MCP_URL").ok_or_else(|| {
        McpError::Usage(
            "http needs --url with the address AI clients reach it at (or HEADQUARTER_MCP_URL)."
                .into(),
        )
    })?;
    let listen = value("--listen", "HEADQUARTER_MCP_LISTEN").unwrap_or_else(|| LISTEN.to_owned());
    let listen: SocketAddr = listen
        .parse()
        .map_err(|_| McpError::Usage(format!("'{listen}' is not an address and port.")))?;
    let mut origins: Vec<String> = rest
        .iter()
        .zip(rest.iter().skip(1))
        .filter(|(flag, _)| flag.as_str() == "--origin")
        .map(|(_, origin)| origin.clone())
        .collect();
    origins.extend(
        std::env::var("HEADQUARTER_MCP_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|origin| !origin.is_empty())
            .map(str::to_owned),
    );
    let plain = rest.iter().any(|arg| arg == "--allow-http")
        || std::env::var("HEADQUARTER_MCP_ALLOW_HTTP").as_deref() == Ok("true");
    let mut proxies: Vec<String> = rest
        .iter()
        .zip(rest.iter().skip(1))
        .filter(|(flag, _)| flag.as_str() == "--trusted-proxy")
        .map(|(_, address)| address.clone())
        .collect();
    proxies.extend(
        std::env::var("HEADQUARTER_MCP_TRUSTED_PROXIES")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|address| !address.is_empty())
            .map(str::to_owned),
    );
    let proxies = proxies
        .iter()
        .map(|address| {
            address
                .parse()
                .map_err(|_| McpError::Usage(format!("'{address}' is not an IP address.")))
        })
        .collect::<McpResult<Vec<_>>>()?;
    // Behind a proxy on this machine every visitor looks like the proxy, so without its name
    // one stranger's wrong passwords would keep everybody out.
    if url.starts_with("https://") && listen.ip().is_loopback() && proxies.is_empty() {
        return Err(McpError::Usage(
            "Name the reverse proxy in front with --trusted-proxy 127.0.0.1 (or HEADQUARTER_MCP_TRUSTED_PROXIES)."
                .into(),
        ));
    }
    Ok(http::Options {
        read_only: read_only_environment()?,
        proxies,
        listen,
        server,
        hub: value("--hub-url", "HEADQUARTER_MCP_HUB_URL"),
        url,
        plain,
        origins,
    })
}
