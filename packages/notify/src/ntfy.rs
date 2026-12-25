//! Push messages through an [ntfy](https://ntfy.sh) server, which its app on Android and iOS
//! receives. The server may be one's own.

use async_trait::async_trait;
use bytes::Bytes;
use headquarter_core::{DomainError, DomainResult, Message, Notifier};
use http_body_util::Full;
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use hyper::{Request, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::{ClientConfig, RootCertStore};
use serde_json::json;
use url::Url;

use crate::{SetupError, TIMEOUT};

const KEY: &str = "notify.push.failed";

/// ntfy turns a longer message into an attachment, which phones do not show.
const TEXT_BYTES: usize = 3500;

/// One topic of an ntfy server.
pub struct Ntfy {
    server: Uri,
    topic: String,
    /// The `Authorization` header, marked sensitive so it is never printed.
    authorization: Option<HeaderValue>,
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl Ntfy {
    /// The topic at `address`, such as `https://ntfy.example.com/headquarter`, with an access
    /// `token` where the server asks for one.
    pub fn new(address: &str, token: Option<&str>) -> Result<Self, SetupError> {
        const ADDRESS: SetupError = SetupError(
            "the ntfy address must be an http or https URL that ends with the topic, without a user or password",
        );
        let mut url = Url::parse(address).map_err(|_| ADDRESS)?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
        {
            return Err(ADDRESS);
        }
        let path = url.path().trim_end_matches('/').to_owned();
        let (base, topic) = path.rsplit_once('/').ok_or(ADDRESS)?;
        let named = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
        if topic.is_empty() || topic.len() > 64 || !topic.bytes().all(named) {
            return Err(ADDRESS);
        }
        let topic = topic.to_owned();
        // JSON messages go to the server's root and name the topic.
        url.set_path(&format!("{base}/"));
        let authorization = token
            .map(|token| {
                let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
                    .map_err(|_| SetupError("the ntfy token holds characters no token has"))?;
                value.set_sensitive(true);
                Ok(value)
            })
            .transpose()?;
        Ok(Self {
            server: url.as_str().parse().map_err(|_| ADDRESS)?,
            topic,
            authorization,
            client: client()?,
        })
    }

    fn request(&self, message: &Message) -> Result<Request<Full<Bytes>>, hyper::http::Error> {
        let body = json!({
            "topic": self.topic,
            "title": message.title,
            "message": cut(&message.text),
            // 4 is high: it makes a sound and shows on top.
            "priority": if message.urgent { 4 } else { 3 },
        });
        let mut request =
            Request::post(self.server.clone()).header(CONTENT_TYPE, "application/json");
        if let Some(authorization) = &self.authorization {
            request = request.header(AUTHORIZATION, authorization.clone());
        }
        request.body(Full::new(Bytes::from(body.to_string())))
    }
}

fn cut(text: &str) -> &str {
    &text[..text.floor_char_boundary(TEXT_BYTES)]
}

/// An HTTP and HTTPS client on Mozilla's roots; rustls gets its provider explicitly.
fn client() -> Result<Client<HttpsConnector<HttpConnector>, Full<Bytes>>, SetupError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| SetupError("TLS is not available"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let https = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .build();
    Ok(Client::builder(TokioExecutor::new()).build(https))
}

#[async_trait]
impl Notifier for Ntfy {
    fn channel(&self) -> &'static str {
        "push"
    }

    async fn send(&self, message: &Message) -> DomainResult<()> {
        let request = self
            .request(message)
            .map_err(|error| DomainError::internal(KEY, error))?;
        let response = tokio::time::timeout(TIMEOUT, self.client.request(request))
            .await
            .map_err(|_| DomainError::internal(KEY, "timed out"))?
            .map_err(|error| DomainError::internal(KEY, error))?;
        if response.status().is_success() {
            Ok(())
        } else {
            let status = response.status();
            Err(DomainError::internal(
                KEY,
                format!("the ntfy server answered {status}"),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    fn message() -> Message {
        Message {
            title: "Critical: nas: Temperature is 91 °C".to_owned(),
            text: "é".repeat(TEXT_BYTES),
            urgent: true,
        }
    }

    #[test]
    fn takes_only_the_address_of_a_topic() {
        let ntfy = Ntfy::new("https://example.com/push/alerts/", None).expect("valid");
        assert_eq!(ntfy.server, "https://example.com/push/");
        assert_eq!(ntfy.topic, "alerts");
        for bad in [
            "ntfy.example.com/alerts",
            "ftp://example.com/alerts",
            "https://example.com",
            "https://user:secret@example.com/alerts",
            "https://example.com/a b",
            "https://example.com/alerts?auth=secret",
        ] {
            let error = Ntfy::new(bad, None).err().expect(bad).to_string();
            assert!(!error.contains("secret"));
        }
        assert!(Ntfy::new("https://example.com/alerts", Some("a\nb")).is_err());
    }

    /// Answers one request with `status` and returns it.
    async fn serve(listener: TcpListener, status: &str) -> String {
        let (mut stream, _) = listener.accept().await.expect("accepted");
        let mut request = Vec::new();
        let mut chunk = [0; 4096];
        loop {
            let read = stream.read(&mut chunk).await.expect("read");
            request.extend_from_slice(&chunk[..read]);
            if request.ends_with(b"}") {
                break;
            }
        }
        let answer = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n");
        stream.write_all(answer.as_bytes()).await.expect("written");
        String::from_utf8(request).expect("text")
    }

    #[tokio::test]
    async fn publishes_to_the_topic_and_reports_a_refusal() {
        for (status, sent) in [("200 OK", true), ("403 Forbidden", false)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bound");
            let address = listener.local_addr().expect("address");
            let ntfy =
                Ntfy::new(&format!("http://{address}/alerts"), Some("tk_test")).expect("valid");
            let message = message();
            let (request, result) = tokio::join!(serve(listener, status), ntfy.send(&message));
            assert_eq!(result.is_ok(), sent, "{status}");
            let (head, body) = request.split_once("\r\n\r\n").expect("head and body");
            assert!(head.starts_with("POST / HTTP/1.1"));
            assert!(head.contains("authorization: Bearer tk_test"));
            let body: serde_json::Value = serde_json::from_str(body).expect("json");
            assert_eq!(body["topic"], "alerts");
            assert_eq!(body["title"], message.title);
            assert_eq!(body["priority"], 4);
            assert_eq!(body["message"].as_str().expect("text").len(), TEXT_BYTES);
        }
    }
}
