//! The Headquarter API over HTTPS with hyper and rustls (aws-lc-rs with the hybrid post-quantum
//! key exchange X25519MLKEM768 first, Mozilla's root certificates).
//!
//! It talks only to the server in the profile (or, for `headquarter-mcp http`, the one the operator
//! names). Plain HTTP is allowed for `localhost` and loopback addresses only, unless the operator
//! of the HTTP transport allows a server on a private network, so a session token never crosses a
//! public network in the clear. Errors never carry the token.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue, USER_AGENT};
use hyper::{Method, Request, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use url::{Host, Url};

use crate::error::{McpError, McpResult};

/// The user agent, as the account's session list shows it.
pub const AGENT: &str = concat!("headquarter-mcp/", env!("CARGO_PKG_VERSION"));

/// Longest wait for a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Longest wait for a whole answer.
const TIMEOUT: Duration = Duration::from_secs(60);
/// The largest answer read: a page of 100 devices or a 90 day chart stays far below it.
const LIMIT: usize = 8 * 1024 * 1024;

/// An answer: the status and the JSON body (`Null` when empty or not JSON).
#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub body: Value,
}

impl Answer {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The API's error envelope (`{ error, code }`) as an [`McpError`]: `401` is an expired
    /// session.
    pub fn error(&self) -> McpError {
        if self.status == 401 {
            return McpError::Expired;
        }
        let message = self.body["error"]
            .as_str()
            .or_else(|| self.body["error"]["message"].as_str())
            .unwrap_or("no details")
            .to_owned();
        McpError::Server {
            status: self.status,
            message,
        }
    }
}

/// Whom a request is for.
#[derive(Clone, Copy)]
pub struct Caller<'a> {
    pub agent: &'a str,
    /// The visitor of the hosted server.
    pub visitor: Option<IpAddr>,
}

pub struct Server {
    base: Url,
    /// The origin people open the hub at, which a password sign-in is made for.
    hub: String,
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl Server {
    /// A client for the API at `base` (`https://hq.example.com`).
    pub fn new(base: &str) -> McpResult<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Ok(Self::with_tls(parse(base, false)?, config(roots)?))
    }

    /// A client that also accepts plain `http://` off loopback, for an API on the operator's
    /// private network (`headquarter-mcp http --allow-http`).
    pub fn internal(base: &str) -> McpResult<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Ok(Self::with_tls(parse(base, true)?, config(roots)?))
    }

    fn with_tls(base: Url, tls: ClientConfig) -> Self {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let https = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .wrap_connector(http);
        Self {
            hub: base.origin().ascii_serialization(),
            base,
            client: Client::builder(TokioExecutor::new()).build(https),
        }
    }

    /// For an API reached at another address than the one people open the hub at (`url`, the
    /// hub's `AUTH_PUBLIC_URL`).
    pub fn opened_at(mut self, url: &str) -> McpResult<Self> {
        self.hub = parse(url, false)?.origin().ascii_serialization();
        Ok(self)
    }

    /// The origin people open the hub at.
    pub fn hub(&self) -> &str {
        &self.hub
    }

    pub fn base(&self) -> &str {
        self.base.as_str().trim_end_matches('/')
    }

    /// Sends `body` as JSON to `path` (`api/v1/devices`) with `query` and the bearer `token`.
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        token: Option<&str>,
        body: Option<&Value>,
    ) -> McpResult<Answer> {
        let caller = Caller {
            agent: AGENT,
            visitor: None,
        };
        self.send_as(method, path, query, token, body, caller).await
    }

    /// [`Self::send`] with `agent` as the user agent, which a new session's entry in the
    /// account's session list shows.
    pub async fn send_as(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        token: Option<&str>,
        body: Option<&Value>,
        caller: Caller<'_>,
    ) -> McpResult<Answer> {
        let mut url = self
            .base
            .join(path.trim_start_matches('/'))
            .map_err(|error| McpError::Internal(error.to_string()))?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let uri: Uri = url
            .as_str()
            .parse()
            .map_err(|_| McpError::Usage("The server address is not a valid URL.".into()))?;
        let bytes = match body {
            Some(body) => Bytes::from(
                serde_json::to_vec(body).map_err(|error| McpError::Internal(error.to_string()))?,
            ),
            None => Bytes::new(),
        };
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(USER_AGENT, caller.agent)
            .header(ACCEPT, "application/json");
        // A hub that trusts this server (`AUTH_TRUSTED_PROXIES`) counts its limits for the visitor.
        if let Some(visitor) = caller.visitor {
            request = request.header("x-forwarded-for", visitor.to_string());
        }
        if body.is_some() {
            request = request.header(CONTENT_TYPE, "application/json");
        }
        if let Some(token) = token {
            let mut value =
                HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| McpError::Expired)?;
            value.set_sensitive(true);
            request = request.header(AUTHORIZATION, value);
        }
        let request = request
            .body(Full::new(bytes))
            .map_err(|error| McpError::Internal(error.to_string()))?;
        let exchange = async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|error| McpError::Network(error.to_string()))?;
            let status = response.status().as_u16();
            let bytes = Limited::new(response.into_body(), LIMIT)
                .collect()
                .await
                .map_err(|error| McpError::Network(error.to_string()))?
                .to_bytes();
            let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            Ok(Answer { status, body })
        };
        tokio::time::timeout(TIMEOUT, exchange)
            .await
            .map_err(|_| McpError::Network("Headquarter did not answer in time".into()))?
    }
}

/// A client configuration on aws-lc-rs that trusts `roots`. With rustls's `prefer-post-quantum`
/// feature the provider lists the hybrid post-quantum group `X25519MLKEM768` first and falls back
/// to `X25519` for servers without it.
fn config(roots: RootCertStore) -> McpResult<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| McpError::Internal(error.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Reads a server address: `https`, or `http` for `localhost` and loopback addresses only (any
/// host when `plain`).
pub fn parse(base: &str, plain: bool) -> McpResult<Url> {
    let mut url = Url::parse(base.trim())
        .map_err(|_| McpError::Usage(format!("'{base}' is not a server address.")))?;
    let loopback = match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    };
    match url.scheme() {
        "https" => {}
        "http" if loopback || plain => {}
        _ => {
            return Err(McpError::Usage(
                "The server address must start with https:// (http:// only for localhost).".into(),
            ));
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(McpError::Usage(
            "The server address must not hold a user name or password.".into(),
        ));
    }
    url.set_query(None);
    url.set_fragment(None);
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_hybrid_post_quantum_key_exchange() {
        let tls = config(RootCertStore::empty()).expect("configuration");
        let groups: Vec<rustls::NamedGroup> = tls
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(groups.first(), Some(&rustls::NamedGroup::X25519MLKEM768));
        assert!(
            groups.contains(&rustls::NamedGroup::X25519),
            "classical fallback"
        );
    }

    #[test]
    fn addresses_need_https_off_loopback() {
        assert!(parse("https://hq.example.com", false).is_ok());
        assert!(parse("http://localhost:3000", false).is_ok());
        assert!(parse("http://127.0.0.1:3000", false).is_ok());
        assert!(parse("http://[::1]:3000", false).is_ok());
        assert!(parse("http://hq.example.com", false).is_err());
        assert!(parse("http://192.168.1.10:3000", false).is_err());
        assert!(parse("ftp://hq.example.com", false).is_err());
        let credentials = format!("https://{}@hq.example.com", "me:secret");
        assert!(parse(&credentials, false).is_err());
        assert!(parse("http://192.168.1.10:3000", true).is_ok());
        assert!(parse(&credentials, true).is_err());
    }

    #[test]
    fn paths_join_under_the_base() {
        let url = parse("https://example.com/hq", false).expect("url");
        assert_eq!(
            url.join("api/v1/devices").expect("join").as_str(),
            "https://example.com/hq/api/v1/devices"
        );
    }
}
