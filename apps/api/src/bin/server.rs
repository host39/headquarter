//! HTTP server (the administration API and the device listener), one-shot migration command, the
//! generator of `AUTH_OPAQUE_KEY`, the import of agent releases, and the operator's account
//! commands, which register the first administrator or sign in and print a session token.

use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use headquarter_api::helpers::bootstrap::{self, Accounts, ApiContext, purge};
use headquarter_api::helpers::listener::{self, DeviceLimits};
use headquarter_api::helpers::serve::{Limits, serve as serve_app};
use headquarter_api::helpers::{alerts, apps, firewall_cache, firewall_worker};
use headquarter_api::{AppConfig, FirewallCacheConfig, FirewallWorker};
use headquarter_core::BoxError;
use headquarter_database::Env;
use headquarter_database::operations::{migrate, restored};
use headquarter_logger::Output;
use rsauth::RsAuth;
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// Time to drain account mail and close the application pool, after `Limits::shutdown`.
const CLOSE: Duration = Duration::from_secs(1);

/// Time the server has to answer its health check.
const HEALTH: Duration = Duration::from_secs(3);

#[tokio::main]
async fn main() -> Result<ExitCode, BoxError> {
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next()) {
        (None, None) => Ok(run().await),
        (Some(command), None) if command == "migrate" => Ok(migrate::execute().await),
        // The container's health check: the image has no shell and no `curl`.
        (Some(command), None) if command == "health" => Ok(health().await),
        // Prints a new OPAQUE server setup for the secret store; every instance must share it.
        (Some(command), None) if command == "opaque-setup" => {
            writeln!(io::stdout(), "{}", headquarter_middleware::generate_setup())?;
            Ok(ExitCode::SUCCESS)
        }
        // Ends what a restored dump brought back, before agents can connect (docs/deployment-container.md).
        (Some(command), None) if command == "restored" => {
            restored().await?;
            Ok(ExitCode::SUCCESS)
        }
        (Some(command), None) if command == "reseal" => reseal().await,
        // Imports a downloaded agent release so agents can update through the hub (ADR-012).
        (Some(command), Some(directory)) if command == "release" => {
            let (version, files) = bootstrap::import_release(directory.as_ref()).await?;
            writeln!(
                io::stdout(),
                "Imported agent release {version} with {files} artifacts"
            )?;
            Ok(ExitCode::SUCCESS)
        }
        // Registers the first administrator with `AUTH_SETUP_TOKEN`, or signs an account in, and
        // prints a session token for the administration API (docs/deployment-container.md).
        (Some(command), Some(username)) if command == "admin" || command == "session" => {
            let username = username.to_str().ok_or("api.account.username.invalid")?;
            match account(command == "admin", username).await {
                Ok(token) => {
                    writeln!(io::stdout(), "{token}")?;
                    Ok(ExitCode::SUCCESS)
                }
                Err(error) => {
                    writeln!(io::stderr(), "api.account.failed {error}")?;
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        _ => Err(
            "usage: server [health | migrate | opaque-setup | release <directory> | restored | reseal | \
             admin <username> | session <username>]"
                .into(),
        ),
    }
}

/// Asks the server on this machine for `/health`, and fails when no `200` comes within
/// [`HEALTH`].
async fn health() -> ExitCode {
    let port = std::env::var("PORT")
        .ok()
        .and_then(|port| port.parse().ok())
        .unwrap_or(3000);
    let ask = async {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut status = [0; 12];
        stream.read_exact(&mut status).await?;
        io::Result::Ok(status.ends_with(b" 200"))
    };
    match tokio::time::timeout(HEALTH, ask).await {
        Ok(Ok(true)) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

/// Re-encrypts the account data after a server encryption key change.
async fn reseal() -> Result<ExitCode, BoxError> {
    let Accounts { db, auth, .. } = Accounts::open(Output::Stderr).await?;
    let encryption = auth
        .config()
        .encryption()
        .ok_or("AUTH_ENCRYPTION_KEY is required to reseal account data")?;
    let sealer = rsauth::sealer(encryption, "headquarter");
    let report = rsauth::reseal(&db, &sealer, &[]).await;
    db.close().await;
    let report = report?;
    writeln!(
        io::stdout(),
        "Resealed {} values. {} unreadable, {} remaining.",
        report.resealed,
        report.unreadable,
        report.remaining
    )?;
    Ok(if report.finished() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Runs [`restored::end`] and tells the operator what is left to check.
async fn restored() -> Result<(), BoxError> {
    let config = AppConfig::parse(&Env::load())?;
    let db = bootstrap::open_database(&config, Output::Stderr).await?;
    let report = restored::end(&db, jiff::Timestamp::now()).await;
    db.close().await;
    let report = report?;
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Ended {} sessions and {} access tokens, cancelled {} waiting changes and {} unused \
         enrollment tokens, and removed {} invitation and password reset links: send new ones \
         where they are still needed. Ended {} unfinished authentication requests.\n\n\
         The dump knows nothing of what happened after it was made. Before you open the device \
         port, check these devices, and revoke any that was revoked, replaced or lost since:\n",
        report.sessions,
        report.access_tokens,
        report.changes,
        report.enrollment_tokens,
        report.account_links,
        report.unfinished_authentication
    )?;
    for device in &report.devices {
        let last = device
            .last_activity
            .map_or_else(|| "never".to_owned(), |time| time.to_jiff().to_string());
        // Names come from people and agents: no control characters reach the terminal.
        writeln!(
            out,
            "  {} ({}, {}), last Activity entry {last}",
            printable(&device.name),
            printable(&device.hostname),
            device.state
        )?;
    }
    writeln!(
        out,
        "\nAlso check what people share, the accounts and their roles, and the hub key. Sharing \
         that was switched off since the dump is on again."
    )?;
    Ok(())
}

fn printable(text: &str) -> String {
    text.chars().filter(|char| !char.is_control()).collect()
}

/// Reads the password from the first line of standard input, so it stays out of shell history
/// and process lists, and returns a session token.
async fn account(first: bool, username: &str) -> Result<String, BoxError> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let password = line.trim_end_matches(['\r', '\n']);
    // Standard output carries only the token.
    let Accounts { db, auth, .. } = Accounts::open(Output::Stderr).await?;
    let token = if first {
        let setup = std::env::var("AUTH_SETUP_TOKEN")
            .map_err(|_| "api.account.setup-token.missing AUTH_SETUP_TOKEN")?;
        headquarter_middleware::register_first(&auth, username, password, &setup).await
    } else {
        headquarter_middleware::sign_in(&auth, username, password).await
    };
    db.close().await;
    token
}

async fn run() -> ExitCode {
    let context = match ApiContext::create().await {
        Ok(context) => context,
        Err(error) => {
            #[expect(
                clippy::print_stderr,
                reason = "the logger is not installed yet, so stderr is the only output"
            )]
            {
                eprintln!("api.server.start.failed {error}");
            }
            return ExitCode::FAILURE;
        }
    };

    match serve(context).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error = %error, "api.server.failed");
            ExitCode::FAILURE
        }
    }
}

async fn serve(context: ApiContext) -> Result<(), BoxError> {
    let ApiContext {
        config,
        app,
        device_app,
        polls,
        tls,
        db,
        auth,
        devices,
        telemetry,
        logs,
        commands,
        apps: catalog,
        alerts: watched,
        apps_file,
        jobs: runs,
    } = context;
    let listener = TcpListener::bind((config.host.as_str(), config.port)).await?;
    tracing::info!(
        host = config.host,
        port = config.port,
        environment = %config.environment,
        "api.server.listening"
    );

    if config.firewall_worker.is_forwarder() {
        let served = serve_app(listener, app, Limits::default(), shutdown()).await;
        close_pools(&auth, &db).await;
        return served.map_err(Into::into);
    }

    let agents = agents(&config, tls, device_app, polls.firewall.clone()).await?;
    let owner = match &config.firewall_worker {
        FirewallWorker::Owner(socket) => {
            Some(firewall_worker::start_owner(socket, app.clone()).await?)
        }
        _ => None,
    };
    let cleanup = tokio::spawn(purge(auth.clone(), devices, runs.clone()));
    let jobs = tokio::spawn(bootstrap::telemetry(telemetry, runs.clone()));
    let expiry = tokio::spawn(bootstrap::commands(commands, runs.clone()));
    let storage = tokio::spawn(bootstrap::logs(logs, catalog.clone(), runs.clone()));
    let valkey_probe = match config.firewall_cache {
        FirewallCacheConfig::Memory => None,
        FirewallCacheConfig::Valkey(endpoint) => {
            Some(tokio::spawn(firewall_cache::watch(endpoint, runs.clone())))
        }
    };
    let alerting = tokio::spawn(alerts::watch(watched, config.alerts.file.clone(), runs));
    let health = tokio::spawn(apps::check(catalog.clone()));
    let watcher = apps_file.map(|(path, seen)| tokio::spawn(apps::watch(catalog, path, seen)));
    let served = serve_app(listener, app, Limits::default(), shutdown()).await;
    cleanup.abort();
    jobs.abort();
    expiry.abort();
    storage.abort();
    alerting.abort();
    health.abort();
    if let Some(probe) = valkey_probe {
        probe.abort();
    }
    if let Some(watcher) = watcher {
        watcher.abort();
    }
    agents.abort();
    if let Some(owner) = owner {
        owner.abort();
        let _ = owner.await;
    }
    served?;
    close_pools(&auth, &db).await;
    Ok(())
}

async fn close_pools(auth: &RsAuth, db: &headquarter_database::DbPool) {
    // Closing waits for every connection in use, and a dropped request may still hold one.
    let (_, pool) = tokio::join!(auth.drain(CLOSE), tokio::time::timeout(CLOSE, db.close()));
    if pool.is_err() {
        tracing::warn!("api.server.pool.busy");
    }
    tracing::info!("api.server.stopped");
}

/// Binds the device listener and serves it in the background. Agents hold long polls, so it
/// stops with the server instead of draining.
async fn agents(
    config: &AppConfig,
    tls: Arc<ServerConfig>,
    app: Router,
    firewall: Arc<headquarter_api::helpers::firewall_reads::FirewallReads>,
) -> Result<JoinHandle<()>, BoxError> {
    let socket = TcpListener::bind((config.device_host.as_str(), config.device_port)).await?;
    tracing::info!(
        host = config.device_host,
        port = config.device_port,
        "api.device-listener.listening"
    );
    let networks = Arc::from(config.device_networks.clone());
    Ok(tokio::spawn(listener::serve(
        socket,
        tls,
        networks,
        Arc::from(config.device_trusted_proxies.clone()),
        DeviceLimits::default(),
        app,
        firewall,
    )))
}

/// Resolves on Ctrl+C or SIGTERM so in-flight requests can finish.
async fn shutdown() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::warn!(error = %error, "api.server.signal.unavailable");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = interrupt => tracing::info!(signal = "SIGINT", "api.server.shutdown"),
        () = terminate => tracing::info!(signal = "SIGTERM", "api.server.shutdown"),
    }
}
