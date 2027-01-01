//! The sign-in page of the HTTP transport's authorization server (`docs/mcp.md`, "Sign-In"):
//! one self-contained HTML page with its style inline, no scripts, and nothing from another host.

use std::sync::LazyLock;

use rsauth::base64url::encode;
use sha2::{Digest, Sha256};

const STYLE: &str = "\
:root{color-scheme:light dark;font-family:system-ui,sans-serif}\
body{margin:0;display:flex;justify-content:center;padding:2rem 1rem}\
main{max-width:26rem;width:100%}\
h1{font-size:1.5rem;margin:0 0 1rem}\
p{line-height:1.5}\
label{display:block;margin:1rem 0 .25rem;font-weight:600}\
input[type=text],input[type=password]{box-sizing:border-box;width:100%;padding:.6rem;font-size:1rem}\
.check{display:flex;gap:.5rem;align-items:center;font-weight:400}\
.note{font-size:.9rem;opacity:.8}\
.error{padding:.75rem;border:1px solid #c0392b;border-radius:.5rem}\
button{margin-top:1.5rem;width:100%;padding:.75rem;font-size:1rem;font-weight:600}";

/// The Content Security Policy of every page: the inline style by its hash, nothing else.
pub static POLICY: LazyLock<String> = LazyLock::new(|| {
    let hash = encode(&Sha256::digest(STYLE.as_bytes()))
        .replace('-', "+")
        .replace('_', "/");
    let padding = "=".repeat((4 - hash.len() % 4) % 4);
    format!(
        "default-src 'none'; style-src 'sha256-{hash}{padding}'; frame-ancestors 'none'; base-uri 'none'"
    )
});

/// What the authorize page shows and posts back.
pub struct Request<'a> {
    pub client_id: &'a str,
    pub client_name: &'a str,
    pub redirect_uri: &'a str,
    pub state: Option<&'a str>,
    pub code_challenge: &'a str,
    pub resource: Option<&'a str>,
    pub scope: Option<&'a str>,
    /// The host the code goes to, shown so the person sees who gets access.
    pub host: &'a str,
    /// The Headquarter server the account lives on.
    pub server: &'a str,
}

/// The sign-in form, with an error from the last try and the username typed then.
pub fn authorize(request: &Request<'_>, error: Option<&str>, username: &str) -> String {
    let hidden = [
        ("client_id", Some(request.client_id)),
        ("redirect_uri", Some(request.redirect_uri)),
        ("response_type", Some("code")),
        ("code_challenge", Some(request.code_challenge)),
        ("code_challenge_method", Some("S256")),
        ("state", request.state),
        ("resource", request.resource),
        ("scope", request.scope),
    ]
    .into_iter()
    .filter_map(|(name, value)| {
        value.map(|value| {
            format!(
                r#"<input type="hidden" name="{name}" value="{}">"#,
                escape(value)
            )
        })
    })
    .collect::<String>();
    let error = error
        .map(|message| format!(r#"<p class="error" role="alert">{}</p>"#, escape(message)))
        .unwrap_or_default();
    let body = format!(
        r#"<h1>Connect to Headquarter</h1>
<p><strong>{name}</strong> ({host}) asks to use your Headquarter account at {server}. After you sign in, it can do what your account can: read your devices, telemetry and Activity log, and request or decline changes (or only read, with Read only below), until you sign its session out in Headquarter.</p>
{error}<form method="post" action="/authorize">{hidden}
<label for="username">Username</label>
<input type="text" id="username" name="username" autocomplete="username" required value="{username}">
<label for="password">Password</label>
<input type="password" id="password" name="password" autocomplete="current-password" required>
<label class="check"><input type="checkbox" name="read_only" value="on"> Read only: it can look at devices but not change them</label>
<button type="submit">Sign in and allow</button>
</form>
<p class="note">This MCP server receives your password to sign you in, and whoever runs it holds your Headquarter session while you are connected, so it can do what your account can. Only sign in to a server you trust.</p>"#,
        name = escape(request.client_name),
        host = escape(request.host),
        server = escape(request.server),
        username = escape(username),
    );
    page("Headquarter | Connect", &body)
}

/// A page for a request that cannot go back to the client (an unknown client, a redirect URI
/// that was not registered).
pub fn problem(message: &str) -> String {
    let body = format!(
        r#"<h1>Cannot connect</h1><p class="error" role="alert">{}</p>"#,
        escape(message)
    );
    page("Headquarter | Connect", &body)
}

fn page(title: &str, body: &str) -> String {
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="same-origin"><title>{title}</title><style>{STYLE}</style></head><body><main>{body}</main></body></html>"#
    )
}

/// Escapes text for HTML content and attribute values.
pub fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_style_hash_is_standard_base64() {
        let policy = POLICY.as_str();
        assert!(policy.contains("style-src 'sha256-"));
        assert!(!policy.contains('_') && !policy.contains("'sha256--"));
        assert!(policy.contains("frame-ancestors 'none'"));
    }

    #[test]
    fn text_from_the_client_is_escaped() {
        let request = Request {
            client_id: "id",
            client_name: "<script>alert(1)</script>",
            redirect_uri: "https://a.example/cb?x=\"><b>",
            state: Some("s"),
            code_challenge: "c",
            resource: None,
            scope: None,
            host: "a.example",
            server: "https://hq.example.com",
        };
        let html = authorize(&request, Some("<i>bad</i>"), "\"name");
        assert!(!html.contains("<script>"));
        assert!(!html.contains("\"><b>"));
        assert!(!html.contains("<i>bad"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("value=\"&quot;name\""));
    }
}
