//! Helpers for colocated route tests.

use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use headquarter_core::{Environment, LogLevel};
use headquarter_database::{DbConfig, DbSsl};
use headquarter_middleware::{AuthConfig, RsAuth};
use http_body_util::BodyExt;
use rsauth::testing::Fakes;
use serde_json::Value;
use tower::ServiceExt;

use crate::config::AppConfig;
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
    let config = AuthConfig::builder()
        .setup_token(SETUP_TOKEN)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("test auth config");
    RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config)
        .build()
        .await
        .expect("in-memory RSAuth")
}

pub fn build(config: AppConfig, auth: RsAuth) -> Router {
    let db = headquarter_database::create_pool(&config.db);
    create_app(AppDependencies { config, db, auth })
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
