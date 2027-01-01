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

pub use crate::config::{AppConfig, AppState};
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

    let cors_options = CorsOptions {
        allow_localhost: config.environment.is_local(),
        allowed_origins: config.cors_allowed_origins.clone(),
    };
    let web_dir = config.web_dir.clone();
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

    let (router, openapi) = routes::router(&auth).split_for_parts();

    let router = router
        .merge(routes::docs::router(openapi))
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
        .layer(from_fn_with_state(state.clone(), forget_revoked_policy))
        .layer(from_fn(deadline))
        .layer(catch_panics())
        .layer(from_fn(request_logger))
        .layer(from_fn(request_id))
        .layer(from_fn(security_headers))
        .layer(cors(cors_options))
        .with_state(state)
}

enum PolicyRevocation {
    CurrentSession,
    Session(uuid::Uuid),
    All,
}

fn policy_revocation(method: &Method, path: &str) -> Option<PolicyRevocation> {
    match (method, path) {
        (&Method::POST, "/api/auth/logout") => Some(PolicyRevocation::CurrentSession),
        (
            &Method::POST,
            "/api/auth/sessions/revoke-others"
            | "/api/auth/opaque/password/finish"
            | "/api/auth/opaque/enroll/finish",
        ) => Some(PolicyRevocation::All),
        (&Method::DELETE, path) if path.starts_with("/api/auth/sessions/") => Some(
            path.trim_start_matches("/api/auth/sessions/")
                .parse()
                .map_or(PolicyRevocation::All, PolicyRevocation::Session),
        ),
        (&(Method::PATCH | Method::DELETE | Method::POST), path)
            if path.starts_with("/api/admin/users/") =>
        {
            Some(PolicyRevocation::All)
        }
        _ => None,
    }
}

/// The RSAuth handler remains authoritative. Purge after it confirms the session or account change.
async fn forget_revoked_policy(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let Some(revocation) = policy_revocation(request.method(), request.uri().path()) else {
        return next.run(request).await;
    };
    let (parts, body, session) = match revocation {
        PolicyRevocation::CurrentSession => {
            let (mut parts, body) = request.into_parts();
            let session = match Session::from_request_parts(&mut parts, &state).await {
                Ok(session) => session.binding(&state.auth).await.ok().map(|(_, id)| id),
                Err(_) => None,
            };
            (parts, body, session)
        }
        PolicyRevocation::Session(session) => {
            let (parts, body) = request.into_parts();
            (parts, body, Some(session))
        }
        PolicyRevocation::All => {
            let (parts, body) = request.into_parts();
            (parts, body, None)
        }
    };
    let response = next.run(Request::from_parts(parts, body)).await;
    if response.status().is_success() {
        match session {
            Some(session) => state
                .polls
                .firewall
                .sign_out_status_and_policy_session(session),
            None => state.polls.firewall.invalidate_status_and_policy(None),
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
