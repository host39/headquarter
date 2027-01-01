//! The one adapter to RSAuth ([ADR-005](../../../docs/adr/005-authentication-with-rsauth.md)).
//!
//! People sign in through RSAuth's routes; devices never use RSAuth sessions (ADR-009). Each
//! route group sits behind [`guard`] for its access level, and handlers read the caller with
//! [`Identity`], so no handler names an RSAuth type.

use axum::extract::{FromRequestParts, Request};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::Response;
use headquarter_core::{BoxError, Caller, DomainError, Level};
use rsauth::base64url::encode;
pub use rsauth::opaque::generate_setup;
use rsauth::opaque::{ClientError, Login, Registration};
pub use rsauth::{AuthConfig, Guard, RsAuth};
use rsauth::{
    AuthError, AuthUser, ClientInfo, OptionalAuthUser, Principal, Role, Scope, SignedIn, bearer,
    bind_to_server,
};
use uuid::Uuid;

use crate::HttpError;

/// The guard layer for routes open from `level` up. Signed-out guests pass the `Guest` guard
/// without a caller; the other guards answer `401` without a session and `403` below the level.
pub fn guard(auth: &RsAuth, level: Level) -> Guard {
    match level {
        Level::Guest => auth.guard().optional(),
        Level::User => auth.guard(),
        Level::Manager => auth.guard().require(Role::Manager),
        Level::Administrator => auth.guard().require(Role::Administrator),
    }
}

/// Service reads require an RSAuth access credential with the read scope.
pub fn read_guard(auth: &RsAuth) -> Guard {
    auth.guard().scope(Scope::Read)
}

/// Dedicated MCP reads require a credential with no wider scope.
pub async fn require_read_only(
    user: AuthUser,
    request: Request,
    next: Next,
) -> Result<Response, HttpError> {
    if !user
        .access
        .as_ref()
        .is_some_and(|access| access.scopes == [Scope::Read])
    {
        return Err(HttpError::Auth(Box::new(
            AuthError::forbidden("A read-only credential is required.").into(),
        )));
    }
    Ok(next.run(request).await)
}

/// Only the verified fields a service client needs to check its identity and permissions.
pub struct ReadIdentity {
    pub username: String,
    pub role: &'static str,
}

impl<S: Send + Sync> FromRequestParts<S> for ReadIdentity {
    type Rejection = HttpError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let user = AuthUser::from_request_parts(parts, state)
            .await
            .map_err(|error| HttpError::Auth(Box::new(error)))?;
        Ok(Self {
            username: user.username.as_str().to_owned(),
            role: user.role.as_str(),
        })
    }
}

/// The caller of a request behind [`guard`]. Answers `500` on a route without a guard, a wiring
/// mistake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity(pub Caller);

impl<S: Send + Sync> FromRequestParts<S> for Identity {
    type Rejection = HttpError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let OptionalAuthUser(user) = OptionalAuthUser::from_request_parts(parts, state)
            .await
            .map_err(|error| HttpError::Auth(Box::new(error)))?;
        Ok(Self(user.map_or(Caller::Guest, |user| Caller::Account {
            id: user.user_id.as_uuid(),
            level: level_of(user.role),
        })))
    }
}

/// The session behind an [`Identity`], for an answer that outlives the guard's check.
pub struct Session(String);

impl<S: Send + Sync> FromRequestParts<S> for Session {
    type Rejection = HttpError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(bearer)
            .map(|token| Self(token.to_owned()))
            .ok_or_else(|| HttpError::Auth(Box::new(AuthError::Unauthorized.into())))
    }
}

impl Session {
    /// The caller as they are now. Fails once the session or the account has ended.
    pub async fn caller(&self, auth: &RsAuth) -> Result<Caller, DomainError> {
        Ok(principal_caller(&self.verify(auth).await?))
    }

    /// The current caller and their interactive session ID. A personal access token cannot
    /// continue a browser-owned view.
    pub async fn binding(&self, auth: &RsAuth) -> Result<(Caller, Uuid), DomainError> {
        let principal = self.verify(auth).await?;
        let session = principal
            .session_id
            .filter(|_| principal.require_sign_in().is_ok())
            .ok_or_else(|| DomainError::forbidden("An active sign-in session is required."))?;
        Ok((principal_caller(&principal), session.as_uuid()))
    }

    async fn verify(&self, auth: &RsAuth) -> Result<Principal, DomainError> {
        auth.service()
            .verify(&self.0)
            .await
            .map_err(|error| match error {
                AuthError::Internal { .. } => {
                    DomainError::internal("middleware.auth.verify.failed", error)
                }
                _ => DomainError::forbidden("Your session has ended. Sign in again."),
            })
    }
}

fn principal_caller(principal: &Principal) -> Caller {
    Caller::Account {
        id: principal.user_id.as_uuid(),
        level: level_of(principal.role),
    }
}

/// The access level of an RSAuth role.
pub fn level_of(role: Role) -> Level {
    match role {
        Role::Administrator => Level::Administrator,
        Role::Manager => Level::Manager,
        // A role added to RSAuth later gets the least access until Headquarter maps it.
        _ => Level::User,
    }
}

/// How the operator's commands (`server admin`, `server session`) name themselves in RSAuth's
/// session list.
const CLIENT: &str = "headquarter-server";

/// Registers the first administrator over OPAQUE in this process, with the setup token
/// (`AUTH_SETUP_TOKEN`), and returns a session token for the administration API. Fails once an
/// administrator exists.
pub async fn register_first(
    auth: &RsAuth,
    username: &str,
    password: &str,
    setup_token: &str,
) -> Result<String, BoxError> {
    let opaque = auth.opaque().ok_or("api.auth.password.disabled")?;
    let client = ClientInfo::new(None, CLIENT);
    let (registration, request) =
        Registration::start(password, auth.config().password_min_length())?;
    let step = opaque.register_start(username, &request).await?;
    let registered = registration.finish(password, &step.response)?;
    let signed = opaque
        .register_finish(
            step.token.expose(),
            username,
            Some(setup_token),
            &registered.upload,
            &client,
        )
        .await?;
    Ok(token(signed))
}

/// Signs `username` in over OPAQUE in this process and returns a session token for the
/// administration API. Accounts with a second factor need a client that can answer it.
pub async fn sign_in(auth: &RsAuth, username: &str, password: &str) -> Result<String, BoxError> {
    let opaque = auth.opaque().ok_or("api.auth.password.disabled")?;
    let client = ClientInfo::new(None, CLIENT);
    let (login, request) = Login::start(password)?;
    let step = opaque.login_start(username, &request, &client).await?;
    let logged = login
        .finish(password, &step.response)
        .map_err(|error| match error {
            ClientError::Rejected => "The username or password is wrong. If this is a new device, try a device you have signed in on before or ask an administrator for help.".into(),
            error => BoxError::from(error),
        })?;
    let server = auth.config().public_url();
    let proof = bind_to_server(server, &encode(&logged.session_key))?;
    let signed = opaque
        .login_finish(step.token.expose(), &logged.finalization, &proof, &client)
        .await?
        .session()
        .ok_or("This account has a second factor; sign in with a client that asks for it.")?;
    Ok(token(signed))
}

fn token(signed: SignedIn) -> String {
    signed.token.expose().to_owned()
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::header::AUTHORIZATION;
    use axum::http::{Request, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use http_body_util::BodyExt;
    use std::sync::Arc;

    use rsauth::opaque::Server;
    use rsauth::ports::RandomTokens;
    use rsauth::testing::{FakeOpaque, Fakes, SERVER};
    use rsauth::{ClientInfo, Invitee};
    use tower::ServiceExt;

    use super::*;

    const SETUP_TOKEN: &str = "test-only-setup-token";

    async fn auth() -> RsAuth {
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .setup_token(SETUP_TOKEN)
            .opaque_setup(Fakes::SETUP)
            .build()
            .expect("test config");
        RsAuth::builder()
            .ports(Fakes::new().ports())
            .config(config)
            .build()
            .await
            .expect("in-memory RSAuth")
    }

    /// Registers the first account (an administrator) and returns its session token.
    async fn administrator(auth: &RsAuth) -> String {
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
                &FakeOpaque::upload("test passphrase"),
                &ClientInfo::default(),
            )
            .await
            .expect("first administrator");
        signed.token.expose().to_owned()
    }

    async fn whoami(Identity(caller): Identity) -> String {
        format!("{:?}", caller.level())
    }

    fn app(auth: &RsAuth) -> Router {
        let open = |level| {
            Router::new()
                .route("/", get(whoami))
                .layer(guard(auth, level))
        };
        Router::new()
            .nest("/guest", open(Level::Guest))
            .nest("/user", open(Level::User))
            .nest("/manager", open(Level::Manager))
            .nest("/administrator", open(Level::Administrator))
            .route("/unguarded", get(whoami))
    }

    async fn call(app: &Router, path: &str, token: Option<&str>) -> (StatusCode, String) {
        let mut request = Request::builder().uri(path);
        if let Some(token) = token {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("infallible");
        let status = response.status();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    #[tokio::test]
    async fn guests_reach_only_the_guest_level() {
        let auth = auth().await;
        let app = app(&auth);
        assert_eq!(
            call(&app, "/guest", None).await,
            (StatusCode::OK, "Guest".to_owned())
        );
        // A stale or forged token on a public route is a guest, not an error.
        assert_eq!(
            call(&app, "/guest", Some("forged")).await,
            (StatusCode::OK, "Guest".to_owned())
        );
        for path in ["/user", "/manager", "/administrator"] {
            assert_eq!(
                call(&app, path, None).await.0,
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn administrators_reach_every_level() {
        let auth = auth().await;
        let token = administrator(&auth).await;
        let app = app(&auth);
        for path in ["/guest", "/user", "/manager", "/administrator"] {
            assert_eq!(
                call(&app, path, Some(&token)).await,
                (StatusCode::OK, "Administrator".to_owned()),
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn users_are_refused_above_their_level() {
        let auth = auth().await;
        let admin = administrator(&auth).await;
        let token = account(&auth, &admin, "someone", Role::User).await;
        let app = app(&auth);
        for path in ["/guest", "/user"] {
            assert_eq!(
                call(&app, path, Some(&token)).await,
                (StatusCode::OK, "User".to_owned()),
                "{path}"
            );
        }
        for path in ["/manager", "/administrator"] {
            assert_eq!(
                call(&app, path, Some(&token)).await.0,
                StatusCode::FORBIDDEN,
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn managers_are_refused_administrator_routes() {
        let auth = auth().await;
        let admin = administrator(&auth).await;
        let token = account(&auth, &admin, "lead", Role::Manager).await;
        let app = app(&auth);
        assert_eq!(
            call(&app, "/manager", Some(&token)).await,
            (StatusCode::OK, "Manager".to_owned())
        );
        assert_eq!(
            call(&app, "/administrator", Some(&token)).await.0,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn an_unguarded_route_is_a_wiring_error() {
        let auth = auth().await;
        assert_eq!(
            call(&app(&auth), "/unguarded", None).await.0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn maps_every_role_to_its_level() {
        assert_eq!(level_of(Role::User), Level::User);
        assert_eq!(level_of(Role::Manager), Level::Manager);
        assert_eq!(level_of(Role::Administrator), Level::Administrator);
    }

    #[test]
    fn keeps_the_bearer_challenge() {
        let error = HttpError::Auth(Box::new(rsauth::AuthError::Unauthorized.into()));
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()["www-authenticate"], "Bearer");
    }

    /// Invites and enrolls an account with `role`, signs it in, and returns its session token.
    async fn account(auth: &RsAuth, admin: &str, username: &str, role: Role) -> String {
        let principal = auth.service().verify(admin).await.expect("administrator");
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
            .enroll_finish(step.token.expose(), &FakeOpaque::upload("test passphrase"))
            .await
            .expect("enrolled");
        let client = ClientInfo::default();
        let login = opaque
            .login_start(username, &FakeOpaque::request(), &client)
            .await
            .expect("login");
        let signed = opaque
            .login_finish(
                login.token.expose(),
                &FakeOpaque::finalization("test passphrase"),
                &FakeOpaque::proof(SERVER, "test passphrase"),
                &client,
            )
            .await
            .expect("signed in")
            .session()
            .expect("no second factor");
        signed.token.expose().to_owned()
    }

    #[tokio::test]
    async fn operator_registers_the_first_administrator_then_signs_in() {
        const PASSWORD: &str = "correct horse battery staple";
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .setup_token(SETUP_TOKEN)
            .opaque_setup(generate_setup())
            .password_min_length(20)
            .build()
            .expect("test config");
        // The real OPAQUE server and hashes, for the real client.
        let mut ports = Fakes::new().ports().opaque(Arc::new(Server::new()));
        ports.tokens = Arc::new(RandomTokens);
        let auth = RsAuth::builder()
            .ports(ports)
            .config(config)
            .build()
            .await
            .expect("in-memory RSAuth");
        let app = app(&auth);

        let short = register_first(&auth, "admin", "short passphrase", SETUP_TOKEN)
            .await
            .expect_err("configured minimum applies to the operator");
        assert!(matches!(
            short.downcast_ref::<ClientError>(),
            Some(ClientError::Password(_))
        ));
        register_first(&auth, "admin", PASSWORD, "not-the-setup-token")
            .await
            .expect_err("a wrong setup token");
        let token = register_first(&auth, "admin", PASSWORD, SETUP_TOKEN)
            .await
            .expect("first administrator");
        assert_eq!(
            call(&app, "/administrator", Some(&token)).await,
            (StatusCode::OK, "Administrator".to_owned())
        );
        register_first(&auth, "second", PASSWORD, SETUP_TOKEN)
            .await
            .expect_err("only the first administrator");

        let token = sign_in(&auth, "admin", PASSWORD).await.expect("signed in");
        assert_eq!(
            call(&app, "/administrator", Some(&token)).await,
            (StatusCode::OK, "Administrator".to_owned())
        );
        sign_in(&auth, "admin", "a different passphrase")
            .await
            .expect_err("a wrong password");
    }
}
