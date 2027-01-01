//! Helpers for colocated route tests.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use headquarter_core::testing::{
    FixedClock, MemoryAccounts, MemoryAlerts, MemoryApps, MemoryDevices, MemoryHubKeys, MemoryLogs,
    MemoryNotifier,
};
use headquarter_core::{
    AlertService, AppService, CommandService, ContainerService, DeviceService, Environment,
    LogConfig, LogLevel, LogService, ReleaseService, TelemetryService,
};
use headquarter_database::{DbConfig, DbSsl};
use headquarter_middleware::{AuthConfig, RsAuth};
use headquarter_protocol::{KeyHash, Keys};
use http_body_util::BodyExt;
use rsauth::testing::{FakeOpaque, Fakes, SERVER};
use rsauth::{ClientInfo, Invitee, Role};
use serde_json::Value;
use tower::ServiceExt;
use uuid::Uuid;

use crate::config::{AlertsConfig, AppConfig, LogsConfig};
use crate::helpers::limits::Network;
use crate::{AppDependencies, create_app};

/// Local config whose database is unreachable (port 1), so readiness reports `down`.
pub fn config() -> AppConfig {
    AppConfig {
        environment: Environment::Local,
        host: "127.0.0.1".to_owned(),
        port: 3000,
        log_level: LogLevel::Error,
        auto_migrate: false,
        cors_allowed_origins: Vec::new(),
        device_key_file: PathBuf::from("unused-in-tests.der"),
        device_host: "127.0.0.1".to_owned(),
        device_port: 3443,
        device_networks: Network::list(Network::PRIVATE).expect("valid"),
        device_trusted_proxies: Vec::new(),
        logs: LogsConfig::default(),
        firewall_cache: Default::default(),
        firewall_worker: Default::default(),
        apps_file: None,
        alerts: AlertsConfig::default(),
        palladium: Default::default(),
        web_dir: None,
        db: DbConfig {
            host: "127.0.0.1".to_owned(),
            port: 1,
            database: "test".to_owned(),
            username: "postgres".to_owned(),
            password: "postgres".to_owned(),
            ssl: DbSsl::Disabled,
            pool_max: 1,
            connection_timeout: Duration::from_millis(500),
        },
    }
}

pub const SETUP_TOKEN: &str = "test-only-setup-token";

/// RSAuth on in-memory fakes, with password sign-in and a fixed setup token.
pub async fn auth() -> RsAuth {
    test_auth(&Fakes::new(), false, false).await
}

pub async fn test_auth(fakes: &Fakes, read_credentials: bool, access_tokens: bool) -> RsAuth {
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .read_credentials(read_credentials)
        .access_tokens(access_tokens)
        .setup_token(SETUP_TOKEN)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("test auth config");
    RsAuth::builder()
        .ports(fakes.ports())
        .config(config)
        .build()
        .await
        .expect("in-memory RSAuth")
}

/// The pin every test token carries.
pub const PIN: KeyHash = KeyHash([5; 32]);

/// The device, telemetry and command services on one in-memory repository and a fixed clock.
#[derive(Clone)]
pub struct Services {
    pub devices: DeviceService,
    pub telemetry: TelemetryService,
    pub commands: CommandService,
    pub releases: ReleaseService,
    /// Logs on, in memory.
    pub logs: LogService,
    pub log_store: Arc<MemoryLogs>,
    /// No apps until a test loads a file.
    pub apps: AppService,
    /// Alerts in memory, told to `phone`.
    pub alerts: AlertService,
    pub alert_store: Arc<MemoryAlerts>,
    pub phone: Arc<MemoryNotifier>,
    pub repository: Arc<MemoryDevices>,
    pub clock: Arc<FixedClock>,
}

pub fn services() -> Services {
    let repository = Arc::new(MemoryDevices::default());
    let clock = Arc::new(FixedClock::new());
    let log_store = Arc::new(MemoryLogs::default());
    let alert_store = Arc::new(MemoryAlerts::default());
    let phone = Arc::new(MemoryNotifier::default());
    Services {
        devices: DeviceService::new(
            repository.clone(),
            Arc::new(MemoryAccounts::default()),
            clock.clone(),
            Arc::new(MemoryHubKeys::new(PIN)),
        ),
        telemetry: TelemetryService::new(repository.clone(), repository.clone(), clock.clone(), 45),
        commands: CommandService::new(
            repository.clone(),
            Arc::new(MemoryAccounts::default()),
            clock.clone(),
        ),
        releases: ReleaseService::new(repository.clone(), clock.clone(), Keys::builtin()),
        logs: LogService::new(
            repository.clone(),
            repository.clone(),
            Some(log_store.clone()),
            clock.clone(),
            LogConfig::default(),
        ),
        apps: AppService::new(
            Arc::new(MemoryApps::default()),
            clock.clone(),
            Some("/etc/headquarter/apps.yaml".to_owned()),
        ),
        alerts: AlertService::new(
            alert_store.clone(),
            repository.clone(),
            repository.clone(),
            clock.clone(),
            vec![phone.clone()],
            45,
            None,
        ),
        alert_store,
        phone,
        log_store,
        repository,
        clock,
    }
}

pub fn build(config: AppConfig, auth: RsAuth) -> Router {
    with_services(config, auth, services())
}

pub fn with_services(config: AppConfig, auth: RsAuth, services: Services) -> Router {
    with_services_and_polls(config, auth, services, Arc::default())
}

pub fn with_services_and_polls(
    config: AppConfig,
    auth: RsAuth,
    services: Services,
    polls: Arc<crate::helpers::polls::Polls>,
) -> Router {
    let db = headquarter_database::create_pool(&config.db);
    let containers = ContainerService::new(
        services.apps.clone(),
        services.repository.clone(),
        services.repository.clone(),
        services.logs.clone(),
    );
    create_app(AppDependencies {
        config,
        db,
        auth,
        devices: services.devices,
        telemetry: services.telemetry,
        commands: services.commands,
        releases: services.releases,
        logs: services.logs,
        apps: services.apps,
        containers,
        alerts: services.alerts,
        polls,
        jobs: Arc::default(),
    })
}

pub async fn app_with(config: AppConfig) -> Router {
    build(config, auth().await)
}

pub fn with_auth(auth: RsAuth) -> Router {
    build(config(), auth)
}

pub async fn app() -> Router {
    app_with(config()).await
}

pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

pub async fn send(app: Router, request: Request<Body>) -> TestResponse {
    let response = app.oneshot(request).await.expect("infallible router");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    TestResponse {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

pub async fn get(app: Router, uri: &str) -> TestResponse {
    let request = Request::builder()
        .uri(uri)
        .body(Body::empty())
        .expect("request");
    send(app, request).await
}

const PASSPHRASE: &str = "test passphrase";

/// A signed-in account: its session token and id.
pub struct Account {
    pub token: String,
    pub id: Uuid,
}

/// Registers the first account, an administrator, with the setup token.
pub async fn administrator(auth: &RsAuth) -> Account {
    let opaque = auth.opaque().expect("password sign-in");
    let registration = opaque
        .register_start("admin", &FakeOpaque::request())
        .await
        .expect("registration");
    let signed = opaque
        .register_finish(
            registration.token.expose(),
            "Admin",
            Some(SETUP_TOKEN),
            &FakeOpaque::upload(PASSPHRASE),
            &ClientInfo::default(),
        )
        .await
        .expect("first administrator");
    signed_in(auth, signed.token.expose()).await
}

/// Invites, enrolls and signs in an account with `role`.
pub async fn account(auth: &RsAuth, admin: &Account, username: &str, role: Role) -> Account {
    let principal = auth
        .service()
        .verify(&admin.token)
        .await
        .expect("administrator");
    let invitee = Invitee::new(username, username, role).expect("invitee");
    let enrollment = auth
        .admin()
        .invite(&principal, invitee)
        .await
        .expect("invited");
    let opaque = auth.opaque().expect("password sign-in");
    let step = opaque
        .enroll_start(enrollment.token.expose(), &FakeOpaque::request())
        .await
        .expect("enrollment");
    opaque
        .enroll_finish(step.token.expose(), &FakeOpaque::upload(PASSPHRASE))
        .await
        .expect("enrolled");
    sign_in(auth, username).await
}

/// Opens another interactive session for an enrolled fixture account.
pub async fn sign_in(auth: &RsAuth, username: &str) -> Account {
    let opaque = auth.opaque().expect("password sign-in");
    let client = ClientInfo::default();
    let login = opaque
        .login_start(username, &FakeOpaque::request(), &client)
        .await
        .expect("login");
    let signed = opaque
        .login_finish(
            login.token.expose(),
            &FakeOpaque::finalization(PASSPHRASE),
            &FakeOpaque::proof(SERVER, PASSPHRASE),
            &client,
        )
        .await
        .expect("signed in")
        .session()
        .expect("no second factor");
    signed_in(auth, signed.token.expose()).await
}

async fn signed_in(auth: &RsAuth, token: &str) -> Account {
    let principal = auth.service().verify(token).await.expect("session");
    Account {
        token: token.to_owned(),
        id: principal.user_id.as_uuid(),
    }
}
