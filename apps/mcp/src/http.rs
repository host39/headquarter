//! The MCP server over HTTP (`docs/mcp.md`, "HTTP"): MCP's Streamable HTTP transport at
//! `POST /mcp` for many people at once, with its own OAuth authorization server
//! (`crate::oauth`). It runs on any machine that reaches the API and calls it with each person's
//! own RSAuth session, opened on its sign-in page; it never reads the database.
//!
//! The sign-in page signs in to the API over OPAQUE, so the session shows in the account's
//! session list and revoking it there ends the connection at the next request.
//!
//! It answers every request with one JSON object (no SSE stream, no sessions), which the
//! initialize-based protocol versions allow, so there is no GET stream: other methods get `405`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Form, Query, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, LOCATION, ORIGIN, WWW_AUTHENTICATE,
    X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router, middleware};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::client::{AGENT, Server};
use crate::error::{McpError, McpResult};
use crate::listen;
use crate::oauth::{Approval, Authority, Client, Credential, Grant, Refusal, Tokens};
use crate::pages;
use crate::rpc::{self, VERSIONS};
use crate::serve::respond;
use crate::signin;
use crate::visitors::Visitors;

/// The largest request body.
const BODY_LIMIT: usize = 1024 * 1024;

/// The most messages in one batch.
const BATCH: usize = 20;

/// The longest a sign-in waits for a free slot.
const WAIT: Duration = Duration::from_secs(20);

/// Sign-ins that may run at once: each stretches the password (Argon2id) on this machine, so a
/// small board stays responsive.
const SIGN_INS: usize = 2;

/// How often unused grants are ended.
const SWEEP: Duration = Duration::from_secs(60 * 60);

/// The options of `headquarter-mcp http`.
pub struct Options {
    /// The address to listen on.
    pub listen: SocketAddr,
    /// The Headquarter API (`https://hq.example.com`).
    pub server: String,
    /// The address people open the hub at (its `AUTH_PUBLIC_URL`), when it is not `server`.
    pub hub: Option<String>,
    /// The address AI clients reach this server at (`https://mcp.hq.example.com`): the OAuth
    /// issuer and the base of the resource `/mcp`.
    pub url: String,
    /// Allow plain `http://` to a server that is not on this machine (a private network).
    pub plain: bool,
    /// Origins that may call `/mcp` from a browser; any other `Origin` header is refused.
    pub origins: Vec<String>,
    /// Reverse proxies whose `X-Forwarded-For` names the visitor.
    pub proxies: Vec<IpAddr>,
    /// Every connection is read only, whatever its person chose.
    pub read_only: bool,
}

struct Hosted {
    server: Server,
    /// The public address without a trailing slash.
    url: String,
    origins: Vec<String>,
    authority: Arc<Authority>,
    signing: Semaphore,
    proxies: Vec<IpAddr>,
    visitors: Visitors,
    read_only: bool,
}

impl Hosted {
    fn resource(&self) -> String {
        format!("{}/mcp", self.url)
    }

    /// Signs sessions out in the background (grants that ended, sign-ins that did not finish).
    fn sign_out(self: &Arc<Self>, credentials: Vec<Credential>) {
        for credential in credentials {
            let hosted = Arc::clone(self);
            tokio::spawn(async move {
                if let Err(error) =
                    signin::end_credential(&hosted.server, &credential.token, credential.read_only)
                        .await
                {
                    tracing::warn!(error = %error, "mcp.oauth.sign-out-failed");
                }
            });
        }
    }
}

/// Serves until the process gets `SIGTERM` or Ctrl-C.
pub async fn serve(options: Options) -> McpResult<()> {
    let server = if options.plain {
        Server::internal(&options.server)?
    } else {
        Server::new(&options.server)?
    };
    let server = match &options.hub {
        Some(hub) => server.opened_at(hub)?,
        None => server,
    };
    let listener = tokio::net::TcpListener::bind(options.listen)
        .await
        .map_err(|error| {
            McpError::Usage(format!("Cannot listen on {}: {error}", options.listen))
        })?;
    let mut hosted = hosted(
        server,
        &options.url,
        options.origins,
        options.proxies,
        Arc::default(),
    )?;
    if let Some(hosted) = Arc::get_mut(&mut hosted) {
        hosted.read_only = options.read_only;
    }
    // Ends grants nobody uses, also when nobody signs in.
    let sweeper = Arc::clone(&hosted);
    let sweeping = tokio::spawn(async move {
        let mut every = tokio::time::interval(SWEEP);
        loop {
            every.tick().await;
            sweeper.sign_out(sweeper.authority.sweep());
        }
    });
    tracing::info!(listen = %options.listen, url = %options.url, "mcp.http.listening");
    let served = listen::serve(listener, routes(hosted), stop()).await;
    sweeping.abort();
    served.map_err(|error| McpError::Internal(error.to_string()))
}

/// The routes, for tests. `url` is the public address (see [`Options::url`]); `authority` holds
/// the grants (a test approves sign-ins through it directly).
pub fn router(
    server: Server,
    url: &str,
    origins: Vec<String>,
    proxies: Vec<IpAddr>,
    authority: Arc<Authority>,
) -> McpResult<Router> {
    hosted(server, url, origins, proxies, authority).map(routes)
}

fn hosted(
    server: Server,
    url: &str,
    origins: Vec<String>,
    proxies: Vec<IpAddr>,
    authority: Arc<Authority>,
) -> McpResult<Arc<Hosted>> {
    Ok(Arc::new(Hosted {
        server,
        url: public(url)?,
        origins,
        authority,
        signing: Semaphore::new(SIGN_INS),
        proxies,
        visitors: Visitors::default(),
        read_only: false,
    }))
}

fn routes(hosted: Arc<Hosted>) -> Router {
    Router::new()
        .route("/mcp", post(mcp))
        .route("/.well-known/oauth-protected-resource", get(resource))
        .route("/.well-known/oauth-protected-resource/mcp", get(resource))
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route("/register", post(register))
        .route("/authorize", get(authorize).post(sign_in))
        .route("/token", post(token))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(middleware::from_fn(|request, next| {
            listen::deadlines(BODY_LIMIT, request, next)
        }))
        .with_state(hosted)
}

/// The visitor's address: the peer, or what a trusted proxy says in `X-Forwarded-For`.
fn visitor(proxies: &[IpAddr], peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    let peer = peer.to_canonical();
    if !proxies.contains(&peer) {
        return peer;
    }
    // Proxies append, so the last address that is none of them is the one they saw. Anything
    // before a hop that cannot be read could be the visitor's own words.
    let hops = headers
        .get_all("x-forwarded-for")
        .iter()
        .flat_map(|value| value.to_str().unwrap_or("?").split(','))
        .collect::<Vec<_>>();
    for hop in hops.into_iter().rev() {
        let hop = hop.trim();
        let address = hop
            .parse::<IpAddr>()
            .or_else(|_| hop.parse::<SocketAddr>().map(|socket| socket.ip()));
        match address.map(|address| address.to_canonical()) {
            Ok(address) if proxies.contains(&address) => {}
            Ok(address) => return address,
            Err(_) => break,
        }
    }
    peer
}

/// Reads the public address: `https`, or `http` on a loopback address, at the root of its host.
fn public(url: &str) -> McpResult<String> {
    let parsed = Url::parse(url.trim())
        .map_err(|_| McpError::Usage(format!("'{url}' is not an address.")))?;
    let loopback = match parsed.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    };
    let scheme = parsed.scheme() == "https" || (parsed.scheme() == "http" && loopback);
    let root = parsed.path() == "/" && parsed.query().is_none() && parsed.fragment().is_none();
    if !scheme || !root || !parsed.username().is_empty() {
        return Err(McpError::Usage(
            "--url must be the https:// address of this server's own host, without a path (http:// only for localhost).".into(),
        ));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

async fn stop() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
}

// --- Discovery ---

/// Protected resource metadata (RFC 9728).
async fn resource(State(hosted): State<Arc<Hosted>>) -> Response {
    Json(json!({
        "resource": hosted.resource(),
        "authorization_servers": [hosted.url],
        "bearer_methods_supported": ["header"],
        "resource_name": "Headquarter",
    }))
    .into_response()
}

/// Authorization server metadata (RFC 8414).
async fn metadata(State(hosted): State<Arc<Hosted>>) -> Response {
    let url = &hosted.url;
    Json(json!({
        "issuer": url,
        "authorization_endpoint": format!("{url}/authorize"),
        "token_endpoint": format!("{url}/token"),
        "registration_endpoint": format!("{url}/register"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "authorization_response_iss_parameter_supported": true,
    }))
    .into_response()
}

/// Dynamic client registration (RFC 7591), open to every client: the id encodes the request.
async fn register(body: Bytes) -> Response {
    let Ok(request) = serde_json::from_slice::<Value>(&body) else {
        let refusal = Refusal::new("invalid_client_metadata", "The body is not JSON.");
        return (StatusCode::BAD_REQUEST, Json(refusal.body())).into_response();
    };
    match Client::register(&request) {
        Ok((id, client)) => {
            tracing::info!(client = %client.name, "mcp.oauth.client-registered");
            let issued = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            let body = json!({
                "client_id": id,
                "client_id_issued_at": issued,
                "client_name": client.name,
                "redirect_uris": client.redirects,
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            });
            (StatusCode::CREATED, Json(body)).into_response()
        }
        Err(refusal) => (StatusCode::BAD_REQUEST, Json(refusal.body())).into_response(),
    }
}

// --- Authorization ---

/// An authorization request that passed every check.
struct Checked {
    client_id: String,
    client: Client,
    redirect: String,
    state: Option<String>,
    challenge: String,
    resource: Option<String>,
    scope: Option<String>,
    host: String,
}

/// Checks an authorization request. A failure shows on a page of its own and never redirects:
/// anyone can register a client with any redirect URI, so redirecting errors without a person's
/// sign-in would make this server an open redirector.
fn check(hosted: &Hosted, params: &HashMap<String, String>) -> Result<Checked, String> {
    let value = |name: &str| params.get(name).filter(|value| !value.is_empty()).cloned();
    let client_id = value("client_id").unwrap_or_default();
    let Some(client) = Client::read(&client_id) else {
        return Err(
            "This app is not registered with this server. Remove the connector from the app and add it again.".into(),
        );
    };
    let Some(redirect) = value("redirect_uri").filter(|uri| client.redirects_to(uri)) else {
        return Err("The app asked to send the result to an address it did not register.".into());
    };
    let state = value("state");
    if value("response_type").as_deref() != Some("code") {
        return Err("The app asked for a sign-in flow this server does not offer.".into());
    }
    let challenge = value("code_challenge");
    let Some(challenge) =
        challenge.filter(|_| value("code_challenge_method").as_deref() == Some("S256"))
    else {
        return Err(
            "The app did not protect the sign-in with PKCE (S256), which this server requires."
                .into(),
        );
    };
    let resource = value("resource");
    if let Some(asked) = &resource
        && asked.trim_end_matches('/') != hosted.resource()
        && asked.trim_end_matches('/') != hosted.url
    {
        return Err("The app asked for access to another server.".into());
    }
    let host = Url::parse(&redirect)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_default();
    Ok(Checked {
        client_id,
        client,
        redirect,
        state,
        challenge,
        resource,
        scope: value("scope"),
        host,
    })
}

/// The sign-in page.
async fn authorize(
    State(hosted): State<Arc<Hosted>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    match check(&hosted, &params) {
        Ok(checked) => form(&hosted, &checked, None, "", StatusCode::OK),
        Err(message) => html(StatusCode::BAD_REQUEST, pages::problem(&message)),
    }
}

fn form(
    hosted: &Hosted,
    checked: &Checked,
    error: Option<&str>,
    username: &str,
    status: StatusCode,
) -> Response {
    let request = pages::Request {
        client_id: &checked.client_id,
        client_name: &checked.client.name,
        redirect_uri: &checked.redirect,
        state: checked.state.as_deref(),
        code_challenge: &checked.challenge,
        resource: checked.resource.as_deref(),
        scope: checked.scope.as_deref(),
        host: &checked.host,
        server: hosted.server.base(),
    };
    html(status, pages::authorize(&request, error, username))
}

fn html(status: StatusCode, body: String) -> Response {
    let mut response = (status, Html(body)).into_response();
    let headers = response.headers_mut();
    if let Ok(policy) = HeaderValue::from_str(&pages::POLICY) {
        headers.insert(CONTENT_SECURITY_POLICY, policy);
    }
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `redirect` with `params` added to its query, and the issuer (RFC 9207). The redirect URI was
/// registered, so it parses.
fn with_query(redirect: &str, issuer: &str, params: &[(&str, Option<&str>)]) -> String {
    let Ok(mut url) = Url::parse(redirect) else {
        return redirect.to_owned();
    };
    {
        let mut query = url.query_pairs_mut();
        for (name, value) in params {
            if let Some(value) = value {
                query.append_pair(name, value);
            }
        }
        query.append_pair("iss", issuer);
    }
    url.into()
}

/// `303` to `location`.
fn see(location: &str) -> Response {
    match HeaderValue::from_str(location) {
        Ok(location) => (
            StatusCode::SEE_OTHER,
            [
                (LOCATION, location),
                (CACHE_CONTROL, HeaderValue::from_static("no-store")),
            ],
        )
            .into_response(),
        Err(_) => html(
            StatusCode::BAD_REQUEST,
            pages::problem("The redirect address is not valid."),
        ),
    }
}

/// The sign-in form's post: signs in to the API and sends the code back.
async fn sign_in(
    State(hosted): State<Arc<Hosted>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(params): Form<HashMap<String, String>>,
) -> Response {
    // Only this server's own page may post here.
    if let Some(origin) = headers.get(ORIGIN)
        && origin.as_bytes() != hosted.url.as_bytes()
    {
        return html(
            StatusCode::FORBIDDEN,
            pages::problem("This sign-in came from another site."),
        );
    }
    let checked = match check(&hosted, &params) {
        Ok(checked) => checked,
        Err(message) => return html(StatusCode::BAD_REQUEST, pages::problem(&message)),
    };
    let username = params
        .get("username")
        .map(|name| name.trim())
        .unwrap_or_default();
    let password = Zeroizing::new(params.get("password").cloned().unwrap_or_default());
    let again = |message: &str, status: StatusCode| {
        form(&hosted, &checked, Some(message), username, status)
    };
    if username.is_empty() || password.is_empty() {
        return again("Enter your username and password.", StatusCode::BAD_REQUEST);
    }
    let peer = peer.map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |peer| peer.0.0.ip());
    let visitor = visitor(&hosted.proxies, peer, &headers);
    // Counted before a place is taken, so that one visitor's wrong passwords keep out nobody else.
    if !hosted.visitors.attempt(visitor) {
        return again(
            "Too many sign-in attempts. Wait a while and try again.",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    // Waits a little for a free slot, so a few slow or failed sign-ins do not turn people away.
    let Ok(Ok(_permit)) = tokio::time::timeout(WAIT, hosted.signing.acquire()).await else {
        hosted.visitors.give_back(visitor);
        return again(
            "This server is busy signing other people in. Try again in a moment.",
            StatusCode::TOO_MANY_REQUESTS,
        );
    };
    let (room, ended) = hosted.authority.room();
    hosted.sign_out(ended);
    if !room {
        hosted.visitors.give_back(visitor);
        return again(
            "This server holds as many connections as it can. Try again later.",
            StatusCode::SERVICE_UNAVAILABLE,
        );
    }
    let agent = format!("{AGENT} ({})", checked.client.name);
    let session =
        signin::password(&hosted.server, username, &password, &agent, Some(visitor)).await;
    let session = match session {
        Ok(session) => session,
        Err(error) => {
            // Only wrong credentials count: not a hub that is down or busy.
            if !matches!(error, McpError::Usage(_)) {
                hosted.visitors.give_back(visitor);
            }
            return again(&readable(&error), StatusCode::UNAUTHORIZED);
        }
    };
    hosted.visitors.give_back(visitor);
    let read_only = hosted.read_only || params.contains_key("read_only");
    let token = if read_only {
        match signin::read_credential(&hosted.server, &session, "Headquarter MCP").await {
            Ok(credential) => credential,
            Err(error) => return again(&readable(&error), StatusCode::FORBIDDEN),
        }
    } else {
        session
    };
    let approval = Approval {
        client: checked.client_id.clone(),
        redirect: checked.redirect.clone(),
        challenge: checked.challenge.clone(),
        grant: Grant {
            credential: Credential { token, read_only },
            client: checked.client_id.clone(),
            account: username.to_lowercase(),
        },
    };
    match hosted.authority.approve(approval) {
        Ok(code) => {
            tracing::info!(client = %checked.client.name, read_only, "mcp.oauth.signed-in");
            see(&with_query(
                &checked.redirect,
                &hosted.url,
                &[("code", Some(&code)), ("state", checked.state.as_deref())],
            ))
        }
        Err(credential) => {
            hosted.sign_out(vec![credential]);
            again(
                "This server holds as many connections as it can. Try again later.",
                StatusCode::SERVICE_UNAVAILABLE,
            )
        }
    }
}

/// A sign-in failure in words for the page; server details stay in the log.
fn readable(error: &McpError) -> String {
    match error {
        McpError::Usage(message) => message.clone(),
        McpError::SecondStep => "This account needs a second sign-in step. Use headquarter-mcp login in a terminal on your own machine. If you have not set up an authenticator, do that in the Headquarter portal first.".into(),
        McpError::Server { status: 429, .. } => "Too many sign-in attempts. Wait a while and try again.".into(),
        other => {
            tracing::warn!(error = %other, "mcp.oauth.sign-in-failed");
            "The Headquarter server could not sign you in. Try again later.".into()
        }
    }
}

/// The token endpoint: the code exchange with PKCE and the refresh grant.
async fn token(
    State(hosted): State<Arc<Hosted>>,
    Form(params): Form<HashMap<String, String>>,
) -> Response {
    let value = |name: &str| params.get(name).map(String::as_str).unwrap_or_default();
    let result = match value("grant_type") {
        "authorization_code" => {
            let (result, ended) = hosted.authority.exchange(
                value("code"),
                value("client_id"),
                value("redirect_uri"),
                value("code_verifier"),
            );
            hosted.sign_out(ended);
            result
        }
        "refresh_token" => refresh(&hosted, value("refresh_token"), value("client_id")).await,
        _ => Err(Refusal::new(
            "unsupported_grant_type",
            "Use authorization_code or refresh_token.",
        )),
    };
    let (status, body) = match result {
        Ok(tokens) => (StatusCode::OK, tokens.body()),
        Err(refusal) => (StatusCode::BAD_REQUEST, refusal.body()),
    };
    (
        status,
        [
            (CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                axum::http::header::PRAGMA,
                HeaderValue::from_static("no-cache"),
            ),
        ],
        Json(body),
    )
        .into_response()
}

/// The refresh grant, after checking the session with the API: a revoked session ends the
/// grant here too, not only at the next request.
async fn refresh(hosted: &Arc<Hosted>, token: &str, client: &str) -> Result<Tokens, Refusal> {
    let refused = || Refusal::new("invalid_grant", "The refresh token is unknown or used.");
    let Some((id, grant)) = hosted.authority.holder(token) else {
        hosted.sign_out(hosted.authority.replayed(token).into_iter().collect());
        return Err(refused());
    };
    let me = signin::account(
        &hosted.server,
        &grant.credential.token,
        grant.credential.read_only,
    )
    .await;
    match me {
        Ok(me) if me.ok() => {}
        Ok(me) if me.status == 401 => {
            hosted.authority.end(&id);
            tracing::info!("mcp.oauth.session-ended");
            return Err(Refusal::new(
                "invalid_grant",
                "The Headquarter session ended. Sign in again.",
            ));
        }
        Ok(me) => {
            tracing::warn!(status = me.status, "mcp.oauth.refresh-check-failed");
            return Err(unavailable());
        }
        Err(error) => {
            tracing::warn!(error = %error, "mcp.oauth.refresh-check-failed");
            return Err(unavailable());
        }
    }
    hosted.authority.refresh(token, client)
}

fn unavailable() -> Refusal {
    Refusal::new(
        "temporarily_unavailable",
        "The Headquarter server could not be reached. Try again later.",
    )
}

// --- MCP ---

async fn mcp(State(hosted): State<Arc<Hosted>>, headers: HeaderMap, body: Bytes) -> Response {
    // Web pages must not reach it through a person's browser (DNS rebinding, `docs/mcp.md`).
    if let Some(origin) = headers.get(ORIGIN)
        && !hosted
            .origins
            .iter()
            .any(|allowed| origin.as_bytes() == allowed.as_bytes())
    {
        return reply(
            StatusCode::FORBIDDEN,
            rpc::failure(Value::Null, rpc::INVALID_REQUEST, "Origin not allowed."),
        );
    }
    let Some((id, grant)) = bearer(&headers).and_then(|token| hosted.authority.grant(&token))
    else {
        return unauthorized(&hosted);
    };
    let Ok(message) = serde_json::from_slice::<Value>(&body) else {
        return reply(StatusCode::BAD_REQUEST, rpc::unparsable());
    };
    if let Some(version) = headers
        .get("mcp-protocol-version")
        .and_then(|value| value.to_str().ok())
        && !VERSIONS.contains(&version)
        && rpc::method(&message) != Some("initialize")
    {
        return reply(
            StatusCode::BAD_REQUEST,
            rpc::failure(
                Value::Null,
                rpc::INVALID_REQUEST,
                format!(
                    "Unsupported protocol version {version}; this server speaks {}.",
                    VERSIONS.join(", ")
                ),
            ),
        );
    }
    let batched = message.is_array();
    let messages = match message {
        Value::Array(batch) if batch.is_empty() || batch.len() > BATCH => {
            return reply(
                StatusCode::BAD_REQUEST,
                rpc::failure(
                    Value::Null,
                    rpc::INVALID_REQUEST,
                    format!("Send 1 to {BATCH} messages in a batch."),
                ),
            );
        }
        Value::Array(batch) => batch,
        single => vec![single],
    };
    let mut answers = Vec::new();
    for message in messages {
        match respond(
            &hosted.server,
            &grant.credential.token,
            grant.credential.read_only,
            message,
        )
        .await
        {
            Ok(answer) => answers.extend(answer),
            // It fails only for a session that expired or was revoked: the grant ends with it.
            Err(_) => {
                hosted.authority.end(&id);
                tracing::info!("mcp.oauth.session-ended");
                return unauthorized(&hosted);
            }
        }
    }
    let answer = match answers.len() {
        0 => None,
        1 if !batched => answers.pop(),
        _ => Some(Value::Array(answers)),
    };
    match answer {
        Some(answer) => Json(answer).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let token = value.strip_prefix("Bearer ")?.trim();
    (!token.is_empty()).then(|| token.to_owned())
}

fn reply(status: StatusCode, body: Value) -> Response {
    (status, Json(body)).into_response()
}

/// `401` with the protected resource metadata, so the client starts the sign-in (RFC 9728, 5.1).
fn unauthorized(hosted: &Hosted) -> Response {
    let challenge = format!(
        r#"Bearer resource_metadata="{}/.well-known/oauth-protected-resource/mcp""#,
        hosted.url
    );
    let body = json!({ "error": { "message": "Sign in to Headquarter to use this server.", "code": "UNAUTHORIZED" } });
    let mut response = (StatusCode::UNAUTHORIZED, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&challenge) {
        response.headers_mut().insert(WWW_AUTHENTICATE, value);
    }
    response
}

#[cfg(test)]
mod visitor_tests {
    use super::*;

    #[test]
    fn only_a_trusted_proxy_names_the_visitor() {
        let proxy: IpAddr = "172.18.0.2".parse().expect("address");
        let stranger: IpAddr = "192.0.2.7".parse().expect("address");
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.1, 192.0.2.7"),
        );
        assert_eq!(visitor(&[proxy], proxy, &headers), stranger);
        assert_eq!(visitor(&[], proxy, &headers), proxy);
        assert_eq!(visitor(&[proxy], stranger, &headers), stranger);
        let hop = |value: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert("x-forwarded-for", HeaderValue::from_static(value));
            visitor(&[proxy], proxy, &headers)
        };
        assert_eq!(hop("10.0.0.1, 192.0.2.7:5555"), stranger);
        assert_eq!(hop("10.0.0.1, unknown"), proxy);
    }
}
