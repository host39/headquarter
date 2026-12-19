//! The OAuth 2.1 authorization server of the HTTP transport (`docs/mcp.md`, "Sign-In"), as MCP's
//! authorization spec asks of a server: dynamic client registration (RFC 7591), the
//! authorization code grant with PKCE (S256 only), and refresh tokens that rotate.
//!
//! Everything lives in memory. A sign-in on the authorize page becomes a [`Grant`]: the account's
//! RSAuth session and whether the connection may only read. The access and refresh tokens map to
//! the grant; a restart drops every grant, and people sign in again. Tokens are random and stored
//! as SHA-256 hashes only.
//!
//! Clients need no storage either: a registration is open to anyone (RFC 7591 without an initial
//! access token), so the client id is the registration itself, encoded. That keeps registered
//! clients valid across restarts.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rsauth::base64url::{decode, encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::{Host, Url};
use zeroize::Zeroizing;

/// How long an authorization code is good for.
const CODE_LIFETIME: Duration = Duration::from_secs(60);
/// How long an access token is good for; the client refreshes it after.
pub const ACCESS_LIFETIME: Duration = Duration::from_secs(60 * 60);
/// A grant unused this long ends.
const IDLE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// The most grants (signed-in connections) at a time.
pub const GRANTS: usize = 1024;
/// The most grants of one account; a new sign-in past it ends the account's oldest.
pub const PER_ACCOUNT: usize = 10;
/// The most authorization codes waiting for their exchange.
const CODES: usize = 256;
/// The prefix of client ids, with the format's version.
const CLIENT_PREFIX: &str = "hqm1.";
/// Limits of a registration.
const NAME_LENGTH: usize = 100;
const REDIRECTS: usize = 5;
const REDIRECT_LENGTH: usize = 512;

/// A registered client, read from its id.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Client {
    #[serde(rename = "n")]
    pub name: String,
    #[serde(rename = "r")]
    pub redirects: Vec<String>,
}

/// A refused OAuth request: the error code and a readable description (RFC 6749, 5.2).
#[derive(Debug, PartialEq)]
pub struct Refusal {
    pub code: &'static str,
    pub description: String,
}

impl Refusal {
    pub fn new(code: &'static str, description: impl Into<String>) -> Self {
        Self {
            code,
            description: description.into(),
        }
    }

    pub fn body(&self) -> Value {
        json!({ "error": self.code, "error_description": self.description })
    }
}

impl Client {
    /// Reads a registration request (RFC 7591) and returns the client id and the client. Only
    /// public clients: `token_endpoint_auth_method` must be `none` (or left out).
    pub fn register(request: &Value) -> Result<(String, Self), Refusal> {
        let invalid = |message: &str| Refusal::new("invalid_client_metadata", message);
        if let Some(method) = request.get("token_endpoint_auth_method")
            && method.as_str() != Some("none")
        {
            return Err(invalid(
                "Only public clients (token_endpoint_auth_method none) can register.",
            ));
        }
        let name = request
            .get("client_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or("An AI client");
        // Printable ASCII only: the name goes into the user agent of the account's session.
        let name: String = name
            .chars()
            .filter(|character| character.is_ascii_graphic() || *character == ' ')
            .take(NAME_LENGTH)
            .collect();
        let name = if name.trim().is_empty() {
            "An AI client".to_owned()
        } else {
            name
        };
        let redirects: Vec<String> = request
            .get("redirect_uris")
            .and_then(Value::as_array)
            .map(|uris| {
                uris.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if redirects.is_empty() || redirects.len() > REDIRECTS {
            return Err(Refusal::new(
                "invalid_redirect_uri",
                format!("Register one to {REDIRECTS} redirect URIs."),
            ));
        }
        if let Some(bad) = redirects.iter().find(|uri| !allowed(uri)) {
            return Err(Refusal::new(
                "invalid_redirect_uri",
                format!("'{bad}' is not allowed: use https, or http on a loopback address."),
            ));
        }
        let client = Self { name, redirects };
        let encoded = serde_json::to_vec(&client).map_err(|_| invalid("Unreadable metadata."))?;
        Ok((format!("{CLIENT_PREFIX}{}", encode(&encoded)), client))
    }

    /// The client of a client id, `None` for an id this server never issued.
    pub fn read(id: &str) -> Option<Self> {
        let bytes = decode(id.strip_prefix(CLIENT_PREFIX)?)?;
        let client: Self = serde_json::from_slice(&bytes).ok()?;
        let fits = !client.redirects.is_empty()
            && client.redirects.len() <= REDIRECTS
            && client.redirects.iter().all(|uri| allowed(uri))
            && client.name.len() <= NAME_LENGTH
            && client
                .name
                .chars()
                .all(|character| character.is_ascii_graphic() || character == ' ');
        fits.then_some(client)
    }

    /// True when `uri` is one of the client's redirect URIs. A loopback `http` URI matches on
    /// any port, as native apps pick a free one (RFC 8252, 7.3).
    pub fn redirects_to(&self, uri: &str) -> bool {
        let Ok(asked) = Url::parse(uri) else {
            return false;
        };
        self.redirects.iter().any(|registered| {
            if registered == uri {
                return true;
            }
            let Ok(mut registered) = Url::parse(registered) else {
                return false;
            };
            let mut asked = asked.clone();
            if registered.scheme() != "http" || !loopback(&registered) {
                return false;
            }
            let _ = registered.set_port(None);
            let _ = asked.set_port(None);
            registered == asked
        })
    }
}

/// A redirect URI a client may register: `https`, or `http` to a loopback address, at most 512
/// characters, without a fragment or credentials.
fn allowed(uri: &str) -> bool {
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    uri.len() <= REDIRECT_LENGTH
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && match url.scheme() {
            "https" => url.host().is_some(),
            "http" => loopback(&url),
            _ => false,
        }
}

fn loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

/// A signed-in connection: the account's session and what the connection may do with it.
pub struct Grant {
    /// The RSAuth session the sign-in opened; revoking it ends the grant.
    pub session: Zeroizing<String>,
    /// The person chose Read only on the sign-in page: no tool that changes anything.
    pub read_only: bool,
    pub client: String,
    /// The account's username as typed, lowercased: grants per account are bounded.
    pub account: String,
}

/// What the authorize page hands over once the person signed in.
pub struct Approval {
    pub client: String,
    pub redirect: String,
    pub challenge: String,
    pub grant: Grant,
}

/// Tokens of a successful exchange or refresh.
pub struct Tokens {
    pub access: String,
    pub refresh: String,
}

impl Tokens {
    pub fn body(&self) -> Value {
        json!({
            "access_token": self.access,
            "token_type": "Bearer",
            "expires_in": ACCESS_LIFETIME.as_secs(),
            "refresh_token": self.refresh,
        })
    }
}

type Hash = [u8; 32];

struct Entry {
    grant: Arc<Grant>,
    used: Instant,
}

struct Pending {
    approval: Approval,
    expires: Instant,
}

#[derive(Default)]
struct State {
    codes: HashMap<Hash, Pending>,
    grants: HashMap<Hash, Entry>,
    /// Access token hash to grant id and expiry.
    access: HashMap<Hash, (Hash, Instant)>,
    /// Refresh token hash to grant id.
    refresh: HashMap<Hash, Hash>,
}

impl State {
    /// Removes a grant and every token of it.
    fn end(&mut self, id: &Hash) -> Option<Arc<Grant>> {
        self.access.retain(|_, (grant, _)| grant != id);
        self.refresh.retain(|_, grant| grant != id);
        self.grants.remove(id).map(|entry| entry.grant)
    }

    /// Drops expired codes and tokens and idle grants; returns their sessions to sign out.
    fn sweep(&mut self, now: Instant) -> Vec<Zeroizing<String>> {
        let expired: Vec<Hash> = self
            .codes
            .iter()
            .filter(|(_, pending)| pending.expires <= now)
            .map(|(code, _)| *code)
            .collect();
        let mut sessions: Vec<Zeroizing<String>> = expired
            .iter()
            .filter_map(|code| self.codes.remove(code))
            .map(|pending| pending.approval.grant.session)
            .collect();
        self.access.retain(|_, (_, expires)| *expires > now);
        let idle: Vec<Hash> = self
            .grants
            .iter()
            .filter(|(_, entry)| now.duration_since(entry.used) > IDLE)
            .map(|(id, _)| *id)
            .collect();
        sessions.extend(
            idle.iter()
                .filter_map(|id| self.end(id))
                .map(|grant| grant.session.clone()),
        );
        sessions
    }

    /// Ends the oldest grants of `account` until one more fits; returns their sessions.
    fn trim(&mut self, account: &str) -> Vec<Zeroizing<String>> {
        let mut mine: Vec<(Instant, Hash)> = self
            .grants
            .iter()
            .filter(|(_, entry)| entry.grant.account == account)
            .map(|(id, entry)| (entry.used, *id))
            .collect();
        mine.sort();
        let over = (mine.len() + 1).saturating_sub(PER_ACCOUNT);
        mine.iter()
            .take(over)
            .filter_map(|(_, id)| self.end(id))
            .map(|grant| grant.session.clone())
            .collect()
    }
}

/// The authorization server's memory.
#[derive(Default)]
pub struct Authority {
    state: Mutex<State>,
}

impl Authority {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// True while another grant fits. Returns the grants that ended for being idle, whose
    /// sessions the caller signs out.
    pub fn room(&self) -> (bool, Vec<Zeroizing<String>>) {
        let mut state = self.lock();
        let ended = state.sweep(Instant::now());
        let room = state.grants.len() + state.codes.len() < GRANTS && state.codes.len() < CODES;
        (room, ended)
    }

    /// Keeps an approval for its code exchange and returns the code, or gives its session back
    /// when the server is full, for the caller to sign out.
    pub fn approve(&self, approval: Approval) -> Result<String, Zeroizing<String>> {
        let mut state = self.lock();
        if state.grants.len() + state.codes.len() >= GRANTS || state.codes.len() >= CODES {
            return Err(approval.grant.session);
        }
        let code = token();
        state.codes.insert(
            hash(&code),
            Pending {
                approval,
                expires: Instant::now() + CODE_LIFETIME,
            },
        );
        Ok(code)
    }

    /// Exchanges an authorization code (single use) with the PKCE `verifier`. A code that fails
    /// any check is used up. Either way the sessions to sign out come back: the refused code's,
    /// or those of the account's oldest grants past [`PER_ACCOUNT`].
    pub fn exchange(
        &self,
        code: &str,
        client: &str,
        redirect: &str,
        verifier: &str,
    ) -> (Result<Tokens, Refusal>, Vec<Zeroizing<String>>) {
        let mut state = self.lock();
        let Some(pending) = state.codes.remove(&hash(code)) else {
            return (
                Err(invalid_grant("The authorization code is unknown or used.")),
                Vec::new(),
            );
        };
        let approval = pending.approval;
        let refusal = if pending.expires <= Instant::now() {
            Some("The authorization code expired.")
        } else if approval.client != client {
            Some("The authorization code belongs to another client.")
        } else if approval.redirect != redirect {
            Some("The redirect URI does not match the authorization request.")
        } else if !pkce(verifier, &approval.challenge) {
            Some("The code verifier does not match the code challenge.")
        } else {
            None
        };
        if let Some(message) = refusal {
            return (Err(invalid_grant(message)), vec![approval.grant.session]);
        }
        let ended = state.trim(&approval.grant.account);
        let id = hash(&token());
        state.grants.insert(
            id,
            Entry {
                grant: Arc::new(approval.grant),
                used: Instant::now(),
            },
        );
        (Ok(issue(&mut state, id)), ended)
    }

    /// The grant of a refresh token, so the caller can check its session before [`Self::refresh`].
    pub fn holder(&self, refresh: &str) -> Option<(Hash, Arc<Grant>)> {
        let state = self.lock();
        let id = *state.refresh.get(&hash(refresh))?;
        let entry = state.grants.get(&id)?;
        Some((id, Arc::clone(&entry.grant)))
    }

    /// Exchanges a refresh token for new tokens; the old refresh token stops working.
    pub fn refresh(&self, refresh: &str, client: &str) -> Result<Tokens, Refusal> {
        let mut state = self.lock();
        let Some(id) = state.refresh.get(&hash(refresh)).copied() else {
            return Err(invalid_grant("The refresh token is unknown or used."));
        };
        let Some(entry) = state.grants.get_mut(&id) else {
            return Err(invalid_grant("The refresh token is unknown or used."));
        };
        if entry.grant.client != client {
            return Err(invalid_grant(
                "The refresh token belongs to another client.",
            ));
        }
        entry.used = Instant::now();
        state.refresh.remove(&hash(refresh));
        Ok(issue(&mut state, id))
    }

    /// The grant of an access token, with its id.
    pub fn grant(&self, access: &str) -> Option<(Hash, Arc<Grant>)> {
        let mut state = self.lock();
        let now = Instant::now();
        let (id, expires) = *state.access.get(&hash(access))?;
        if expires <= now {
            return None;
        }
        let entry = state.grants.get_mut(&id)?;
        entry.used = now;
        Some((id, Arc::clone(&entry.grant)))
    }

    /// Ends a grant: its tokens stop working at once.
    pub fn end(&self, id: &Hash) -> Option<Arc<Grant>> {
        self.lock().end(id)
    }

    /// The number of grants, for tests and logs.
    pub fn grants(&self) -> usize {
        self.lock().grants.len()
    }
}

/// New tokens for grant `id`; its earlier access tokens stop working, so a grant holds one.
fn issue(state: &mut State, id: Hash) -> Tokens {
    state.access.retain(|_, (grant, _)| *grant != id);
    let tokens = Tokens {
        access: token(),
        refresh: token(),
    };
    state
        .access
        .insert(hash(&tokens.access), (id, Instant::now() + ACCESS_LIFETIME));
    state.refresh.insert(hash(&tokens.refresh), id);
    tokens
}

fn invalid_grant(message: &str) -> Refusal {
    Refusal::new("invalid_grant", message)
}

/// True when the S256 `challenge` is the hash of `verifier` (RFC 7636), which must be 43 to 128
/// unreserved characters.
pub fn pkce(verifier: &str, challenge: &str) -> bool {
    let shaped = (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte));
    shaped && encode(&Sha256::digest(verifier.as_bytes())) == challenge
}

/// A new random token: 32 bytes, base64url.
pub fn token() -> String {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut_slice()).expect("the platform has a secure random generator");
    encode(bytes.as_slice())
}

fn hash(token: &str) -> Hash {
    Sha256::digest(token.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(client: &str) -> Grant {
        Grant {
            session: Zeroizing::new("session".into()),
            read_only: false,
            client: client.to_owned(),
            account: "alice".to_owned(),
        }
    }

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn approve(authority: &Authority, client: &str) -> String {
        let approval = Approval {
            client: client.to_owned(),
            redirect: "https://client.example/callback".into(),
            challenge: CHALLENGE.into(),
            grant: grant(client),
        };
        authority.approve(approval).expect("room")
    }

    #[test]
    fn pkce_follows_rfc_7636() {
        assert!(pkce(VERIFIER, CHALLENGE));
        assert!(!pkce("short", CHALLENGE));
        assert!(!pkce(&VERIFIER.replace('d', "e"), CHALLENGE));
    }

    #[test]
    fn registrations_round_trip_and_check_redirects() {
        let request = json!({
            "client_name": "Claude",
            "redirect_uris": ["https://claude.example/callback", "http://127.0.0.1/cb"],
        });
        let (id, client) = Client::register(&request).expect("registered");
        assert_eq!(Client::read(&id), Some(client.clone()));
        assert!(client.redirects_to("https://claude.example/callback"));
        assert!(client.redirects_to("http://127.0.0.1:53111/cb"));
        assert!(!client.redirects_to("https://claude.example/other"));
        assert!(!client.redirects_to("https://evil.example/callback"));
        assert_eq!(Client::read("hqm1.junk"), None);
        assert_eq!(Client::read("other"), None);
        for bad in [
            json!({ "redirect_uris": ["http://evil.example/cb"] }),
            json!({ "redirect_uris": ["javascript:alert(1)"] }),
            json!({ "redirect_uris": ["https://a.example/cb#frag"] }),
            json!({ "redirect_uris": [] }),
            json!({ "redirect_uris": ["https://a.example/cb"], "token_endpoint_auth_method": "client_secret_basic" }),
        ] {
            assert!(Client::register(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_code_is_single_use_and_checks_pkce_client_and_redirect() {
        let authority = Authority::default();
        let redirect = "https://client.example/callback";
        let code = approve(&authority, "a");
        assert!(
            authority
                .exchange(&code, "b", redirect, VERIFIER)
                .0
                .is_err()
        );
        assert!(
            authority
                .exchange(&code, "a", redirect, VERIFIER)
                .0
                .is_err()
        );

        let code = approve(&authority, "a");
        let (refused, sessions) =
            authority.exchange(&code, "a", redirect, &VERIFIER.replace('d', "e"));
        assert_eq!(
            refused.err().map(|refusal| refusal.code),
            Some("invalid_grant")
        );
        assert_eq!(sessions.len(), 1, "the session is handed back to sign out");

        let code = approve(&authority, "a");
        let tokens = authority
            .exchange(&code, "a", redirect, VERIFIER)
            .0
            .expect("tokens");
        let (id, _) = authority.grant(&tokens.access).expect("grant");
        assert!(authority.grant(&tokens.refresh).is_none());

        // Refresh rotates: the old refresh and access tokens are spent, the grant stays.
        assert!(authority.refresh(&tokens.refresh, "b").is_err());
        assert!(authority.holder(&tokens.refresh).is_some());
        let fresh = authority.refresh(&tokens.refresh, "a").expect("refreshed");
        assert!(authority.refresh(&tokens.refresh, "a").is_err());
        assert!(authority.grant(&tokens.access).is_none());
        assert!(authority.grant(&fresh.access).is_some());

        // Ending the grant stops every token.
        assert!(authority.end(&id).is_some());
        assert!(authority.grant(&fresh.access).is_none());
        assert!(authority.refresh(&fresh.refresh, "a").is_err());
        assert_eq!(authority.grants(), 0);
    }

    #[test]
    fn one_account_holds_a_bounded_number_of_grants() {
        let authority = Authority::default();
        let redirect = "https://client.example/callback";
        let mut first = None;
        let mut ended = 0;
        for _ in 0..PER_ACCOUNT + 3 {
            let code = approve(&authority, "a");
            let (tokens, sessions) = authority.exchange(&code, "a", redirect, VERIFIER);
            first.get_or_insert(tokens.expect("tokens").access);
            ended += sessions.len();
        }
        assert_eq!(authority.grants(), PER_ACCOUNT);
        assert_eq!(
            ended, 3,
            "the oldest grants end and their sessions sign out"
        );
        assert!(authority.grant(&first.expect("first")).is_none());
    }
}
