//! HTTP adapter: builds the axum apps from their dependencies: [`create_app`] for people on the
//! administration API and [`create_device_app`] for agents on the device listener.
//!
//! The server gets its dependencies from [`helpers::bootstrap::ApiContext::create`].
//! Route handlers never wire services themselves.

pub mod config;
pub mod helpers;
pub mod routes;

use std::sync::Arc;

use axum::Router;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::Method;
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::Response;
use headquarter_core::{
    AgentService, AlertService, AppService, CommandService, ContainerService, DeviceService,
    LogService, ReleaseService, TelemetryService,
};
use headquarter_database::DbPool;
use headquarter_middleware::{
    CorsOptions, RsAuth, Session, catch_panics, cors, deadline, method_not_allowed, not_found,
    request_id, request_logger, security_headers,
};
use tokio::sync::Semaphore;

pub use crate::config::{
    AppConfig, AppState, FirewallCacheConfig, FirewallValkeyUrl, FirewallWorker,
};
use crate::helpers::jobs::Jobs;
use crate::helpers::polls::Polls;
use crate::routes::agent::AgentState;

pub struct AppDependencies {
    pub config: AppConfig,
    pub db: DbPool,
    pub auth: RsAuth,
    pub devices: DeviceService,
    pub telemetry: TelemetryService,
    pub logs: LogService,
    pub commands: CommandService,
    pub releases: ReleaseService,
    pub apps: AppService,
    pub containers: ContainerService,
    pub alerts: AlertService,
    pub polls: Arc<Polls>,
    pub jobs: Arc<Jobs>,
}

pub fn create_app(dependencies: AppDependencies) -> Router {
    let AppDependencies {
        config,
        db,
        auth,
        devices,
        telemetry,
        logs,
        commands,
        releases,
        apps,
        containers,
        alerts,
        polls,
        jobs,
    } = dependencies;

    if !config.firewall_worker.is_forwarder()
        && let FirewallCacheConfig::Valkey(endpoint) = &config.firewall_cache
    {
        polls.firewall.use_valkey(endpoint.clone());
    }
    let cors_options = CorsOptions {
        allow_localhost: config.environment.is_local(),
        allowed_origins: config.cors_allowed_origins.clone(),
    };
    let web_dir = if config.firewall_worker.is_forwarder() {
        None
    } else {
        config.web_dir.clone()
    };
    let state = AppState {
        config: Arc::new(config),
        db,
        auth: auth.clone(),
        devices,
        telemetry,
        logs,
        commands,
        releases,
        apps,
        containers,
        alerts,
        streams: Arc::new(Semaphore::new(routes::apps::STREAMS)),
        polls,
        jobs,
    };

    let router = if state.config.firewall_worker.is_forwarder() {
        routes::health::router()
            .merge(routes::devices::firewall_worker_routes(&auth))
            .split_for_parts()
            .0
    } else {
        let (router, openapi) = routes::router(&auth).split_for_parts();
        if state.config.environment.is_local() {
            router.merge(routes::docs::router(openapi))
        } else {
            router
        }
    }
    .method_not_allowed_fallback(method_not_allowed);
    let router = match web_dir {
        Some(dir) => {
            let files = routes::web::files(&dir);
            router.fallback(move |request| routes::web::serve(files.clone(), request))
        }
        None => router.fallback(not_found),
    };

    // `layer` wraps everything added before it, so the last layer is the outermost.
    router
        .layer(from_fn_with_state(
            state.clone(),
            forget_revoked_firewall_reads,
        ))
        .layer(from_fn(deadline))
        .layer(catch_panics())
        .layer(from_fn(request_logger))
        .layer(from_fn(request_id))
        .layer(from_fn(security_headers))
        .layer(cors(cors_options))
        .with_state(state)
}

enum FirewallSessionRevocation {
    CurrentSession,
    OtherSessions,
    PasswordChange,
    Session(uuid::Uuid),
    Account(uuid::Uuid),
    UnknownAccount,
}

fn firewall_session_revocation(method: &Method, path: &str) -> Option<FirewallSessionRevocation> {
    match (method, path) {
        (&Method::POST, "/api/auth/logout") => Some(FirewallSessionRevocation::CurrentSession),
        (&Method::POST, "/api/auth/sessions/revoke-others") => {
            Some(FirewallSessionRevocation::OtherSessions)
        }
        (&Method::POST, "/api/auth/opaque/password/finish") => {
            Some(FirewallSessionRevocation::PasswordChange)
        }
        (&Method::POST, "/api/auth/opaque/enroll/finish") => {
            Some(FirewallSessionRevocation::UnknownAccount)
        }
        (&Method::DELETE, path) => path
            .strip_prefix("/api/auth/sessions/")
            .and_then(|id| id.parse().ok())
            .map(FirewallSessionRevocation::Session)
            .or_else(|| firewall_admin_account(path).map(FirewallSessionRevocation::Account)),
        (&(Method::PATCH | Method::POST), path) => {
            firewall_admin_account(path).map(FirewallSessionRevocation::Account)
        }
        _ => None,
    }
}

fn firewall_admin_account(path: &str) -> Option<uuid::Uuid> {
    path.strip_prefix("/api/admin/users/")?
        .split('/')
        .next()?
        .parse()
        .ok()
}

/// The RSAuth handler remains authoritative. Purge after it confirms the session or account change.
async fn forget_revoked_firewall_reads(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let Some(revocation) = firewall_session_revocation(request.method(), request.uri().path())
    else {
        return next.run(request).await;
    };
    let (mut parts, body) = request.into_parts();
    let binding = if matches!(
        revocation,
        FirewallSessionRevocation::CurrentSession
            | FirewallSessionRevocation::OtherSessions
            | FirewallSessionRevocation::PasswordChange
    ) {
        match Session::from_request_parts(&mut parts, &state).await {
            Ok(session) => session.binding(&state.auth).await.ok(),
            Err(_) => None,
        }
    } else {
        None
    };
    let response = next.run(Request::from_parts(parts, body)).await;
    if response.status().is_success() {
        let firewall = &state.polls.firewall;
        match (revocation, binding) {
            (FirewallSessionRevocation::Session(session), _)
            | (FirewallSessionRevocation::CurrentSession, Some((_, session))) => {
                firewall.sign_out_session(session);
            }
            (FirewallSessionRevocation::OtherSessions, Some((caller, session))) => {
                match caller.id() {
                    Some(account) => firewall.sign_out_account(account, Some(session)),
                    None => firewall.invalidate(None),
                }
            }
            (FirewallSessionRevocation::PasswordChange, Some((caller, session))) => {
                match caller.id() {
                    Some(account) => firewall.revoke_account(account, Some(session)),
                    None => firewall.invalidate(None),
                }
            }
            (FirewallSessionRevocation::Account(account), _) => {
                firewall.revoke_account(account, None);
            }
            // Public recovery can revoke sessions without exposing the affected account.
            _ => firewall.invalidate(None),
        }
    }
    response
}

/// The device listener's app. It shares `polls` with [`create_app`], so administrator actions
/// reach held polls.
pub fn create_device_app(
    agent: AgentService,
    devices: DeviceService,
    telemetry: TelemetryService,
    releases: ReleaseService,
    logs: LogService,
    apps: AppService,
    polls: Arc<Polls>,
) -> Router {
    routes::agent::router(AgentState::new(
        agent, devices, telemetry, releases, logs, apps, polls,
    ))
}
