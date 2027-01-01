//! Route modules. Each exposes `router()` with its OpenAPI-documented handlers; mount it here.
//!
//! People sign in through RSAuth's routes under `/api/auth` (accounts under `/api/admin`).
//! Headquarter's own routes are grouped by access level (ADR-010): each group sits behind
//! `headquarter_middleware::guard(auth, level)`, and handlers read the caller with `Identity`.
//! Device routes never use RSAuth sessions (ADR-009): they live in [`agent`] on the separate
//! device listener.

#[cfg(test)]
mod access_tests;
pub mod agent;
pub mod alerts;
pub mod apps;
pub mod commands;
pub mod devices;
pub mod docs;
pub mod health;
pub mod hub_key;
pub mod jobs;
pub mod logs;
mod mcp;
pub mod releases;
pub mod telemetry;
pub mod web;

use headquarter_middleware::RsAuth;
use utoipa::OpenApi as _;
use utoipa::openapi::OpenApi;
use utoipa::openapi::security::SecurityRequirement;
use utoipa_axum::router::OpenApiRouter;

use crate::config::AppState;
use crate::routes::docs::ApiDoc;

/// Every documented route, collected into one router plus the OpenAPI document.
pub fn router(auth: &RsAuth) -> OpenApiRouter<AppState> {
    // utoipa fills `info.license` from the workspace `license` in Cargo.toml.
    let mut router = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .merge(health::router())
        .merge(devices::router(auth))
        .merge(commands::router(auth))
        .merge(hub_key::router(auth))
        .merge(jobs::router(auth))
        .merge(releases::router(auth))
        .merge(telemetry::router(auth))
        .merge(logs::router(auth))
        .merge(apps::router(auth))
        .merge(alerts::router(auth))
        .nest(
            "/api",
            auth.router().layer(axum::middleware::from_fn(
                headquarter_middleware::vault::device_only_vault,
            )),
        );
    if auth.read_credentials().is_some() {
        router = router.merge(mcp::router(auth));
    }
    mark_sessions(router.get_openapi_mut());
    router
}

/// The routes under `/api/v1/` that also answer without a session, with what anybody may see.
const OPEN: [&str; 3] = [
    "/api/v1/apps",
    "/api/v1/apps/{appKey}",
    "/api/v1/apps/{appKey}/icon",
];

/// Says in the API document which of the hub's routes need a session; RSAuth marks its own.
fn mark_sessions(openapi: &mut OpenApi) {
    let session = SecurityRequirement::new("bearerAuth", Vec::<String>::new());
    for (path, item) in &mut openapi.paths.paths {
        if !path.starts_with("/api/v1/") {
            continue;
        }
        let security = if OPEN.contains(&path.as_str()) {
            vec![SecurityRequirement::default(), session.clone()]
        } else {
            vec![session.clone()]
        };
        for operation in [
            &mut item.get,
            &mut item.put,
            &mut item.post,
            &mut item.delete,
            &mut item.patch,
        ]
        .into_iter()
        .flatten()
        {
            operation.security = Some(security.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
    use axum::http::{Method, Request, StatusCode};
    use headquarter_middleware::REQUEST_ID_HEADER;
    use rsauth::testing::{FakeOpaque, SERVER};
    use rsauth::{ClientInfo, Invitee, Role};
    use serde_json::json;

    use crate::helpers::testing::{SETUP_TOKEN, administrator, app, auth, get, send, with_auth};

    const PASSPHRASE: &str = "test passphrase";

    fn bearer(method: Method, path: &str, token: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(path)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request")
    }

    #[tokio::test]
    async fn first_run_setup_is_public_and_password_only() {
        let response = get(app().await, "/api/auth/setup").await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.body["data"]["needsSetup"], true);
        assert_eq!(response.body["data"]["methods"], json!(["password"]));
        assert_eq!(response.body["data"]["registration"], "off");
        assert_eq!(
            response.body["data"]["administratorPasswordEnrollment"],
            true
        );
        assert_eq!(response.body["data"]["administratorMfaReset"], false);
        assert_eq!(response.body["data"]["passwordRecovery"], false);
        assert_eq!(response.headers[CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    async fn account_routes_require_a_session() {
        let app = app().await;
        for path in [
            "/api/auth/me",
            "/api/admin/users",
            "/api/v1/app-pin-preference",
        ] {
            let response = get(app.clone(), path).await;
            assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(response.headers[WWW_AUTHENTICATE], "Bearer");
            assert_eq!(response.body["code"], "UNAUTHORIZED");
            assert_eq!(
                response.body["requestId"],
                response.headers[REQUEST_ID_HEADER]
                    .to_str()
                    .expect("request id")
            );
        }
    }

    #[tokio::test]
    async fn vault_slot_changes_cannot_add_server_access() {
        let auth = auth().await;
        let admin = administrator(&auth).await;
        let request = |body: serde_json::Value| {
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/auth/vault")
                .header(AUTHORIZATION, format!("Bearer {}", admin.token))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .expect("request")
        };
        let app = with_auth(auth);
        let reply = send(
            app.clone(),
            request(json!({
                "epoch": 1, "proof": "ignored", "seal": "ignored", "serverKey": "ignored"
            })),
        )
        .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(reply.body["code"], "VAULT_DEVICE_ONLY");

        let reply = send(
            app,
            request(json!({
                "epoch": 1, "proof": "ignored", "seal": "ignored"
            })),
        )
        .await;
        assert_ne!(reply.body["code"], "VAULT_DEVICE_ONLY");
    }

    /// The issue's acceptance check: the first administrator finishes setup and calls an
    /// administrator route; a user without the role is refused; signing out ends access.
    #[tokio::test]
    async fn administrators_pass_and_users_are_refused() {
        let auth = auth().await;
        let opaque = auth.opaque().expect("password sign-in");
        let registration = opaque
            .register_start("admin", &FakeOpaque::request())
            .await
            .expect("registration");
        let admin = opaque
            .register_finish(
                registration.token.expose(),
                "Admin",
                Some(SETUP_TOKEN),
                &FakeOpaque::upload(PASSPHRASE),
                &ClientInfo::default(),
            )
            .await
            .expect("first administrator");
        let principal = auth
            .service()
            .verify(admin.token.expose())
            .await
            .expect("administrator session");
        let invitee = Invitee::new("someone", "Someone", Role::User).expect("invitee");
        let enrollment = auth
            .admin()
            .invite(&principal, invitee)
            .await
            .expect("invited");
        let step = opaque
            .enroll_start(enrollment.token.expose(), &FakeOpaque::request())
            .await
            .expect("enrollment");
        opaque
            .enroll_finish(step.token.expose(), &FakeOpaque::upload(PASSPHRASE))
            .await
            .expect("enrolled");
        let client = ClientInfo::default();
        let login = opaque
            .login_start("someone", &FakeOpaque::request(), &client)
            .await
            .expect("login");
        let user = opaque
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

        let app = with_auth(auth);
        let users = |token: &str| bearer(Method::GET, "/api/admin/users", token);
        let admin = admin.token.expose();
        assert_eq!(send(app.clone(), users(admin)).await.status, StatusCode::OK);
        let refused = send(app.clone(), users(user.token.expose())).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert_eq!(refused.body["code"], "FORBIDDEN");

        let logout = send(app.clone(), bearer(Method::POST, "/api/auth/logout", admin)).await;
        assert_eq!(logout.status, StatusCode::NO_CONTENT);
        assert_eq!(
            send(app, users(admin)).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
}
