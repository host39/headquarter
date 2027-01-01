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
/// How long a spent code or refresh token may come back, as after a lost answer, without ending
/// the connection.
const RETRY: Duration = Duration::from_secs(10);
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

/// The upstream bearer and the route that can revoke it.
#[derive(Clone)]
pub struct Credential {
    pub token: Zeroizing<String>,
    pub read_only: bool,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Credential")
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

/// A signed-in connection and the Headquarter credential it acts with.
pub struct Grant {
    pub credential: Credential,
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
    /// The code the grant began with.
    origin: Origin,
    /// The first part of each of the grant's refresh tokens, by which any earlier one is known.
    family: Zeroizing<String>,
    /// The refresh token exchanged last, with when.
    spent: Option<(Hash, Instant)>,
}

/// What the exchange of a grant's code asked for, to tell a replay from a stranger's guess.
struct Origin {
    code: Hash,
    client: String,
    redirect: String,
    challenge: String,
    exchanged: Instant,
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
    fn sweep(&mut self, now: Instant, idle: Duration) -> Vec<Credential> {
        let expired: Vec<Hash> = self
            .codes
            .iter()
            .filter(|(_, pending)| pending.expires <= now)
            .map(|(code, _)| *code)
            .collect();
        let mut sessions: Vec<Credential> = expired
            .iter()
            .filter_map(|code| self.codes.remove(code))
            .map(|pending| pending.approval.grant.credential)
            .collect();
        self.access.retain(|_, (_, expires)| *expires > now);
        let idle: Vec<Hash> = self
            .grants
            .iter()
            .filter(|(_, entry)| now.duration_since(entry.used) > idle)
            .map(|(id, _)| *id)
            .collect();
        sessions.extend(
            idle.iter()
                .filter_map(|id| self.end(id))
                .map(|grant| grant.credential.clone()),
        );
        sessions
    }

    /// Ends the oldest grants of `account` until one more fits; returns their sessions.
    fn trim(&mut self, account: &str) -> Vec<Credential> {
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
            .map(|grant| grant.credential.clone())
            .collect()
    }
}

/// The authorization server's memory.
pub struct Authority {
    state: Mutex<State>,
    idle: Duration,
    retry: Duration,
}

impl Default for Authority {
    fn default() -> Self {
        Self::with_limits(IDLE, RETRY)
    }
}

impl Authority {
    /// An authority whose unused grants end after `idle`, and which forgives a spent code or
    /// refresh token for `retry`.
    pub fn with_limits(idle: Duration, retry: Duration) -> Self {
        Self {
            state: Mutex::default(),
            idle,
            retry,
        }
    }

    /// Ends what expired; returns the sessions to sign out.
    pub fn sweep(&self) -> Vec<Credential> {
        self.lock().sweep(Instant::now(), self.idle)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// True while another grant fits. Returns the grants that ended for being idle, whose
    /// sessions the caller signs out.
    pub fn room(&self) -> (bool, Vec<Credential>) {
        let mut state = self.lock();
        let ended = state.sweep(Instant::now(), self.idle);
        let room = state.grants.len() + state.codes.len() < GRANTS && state.codes.len() < CODES;
        (room, ended)
    }

    /// Keeps an approval for its code exchange and returns the code, or gives its session back
    /// when the server is full, for the caller to sign out.
    pub fn approve(&self, approval: Approval) -> Result<String, Credential> {
        let mut state = self.lock();
        if state.grants.len() + state.codes.len() >= GRANTS || state.codes.len() >= CODES {
            return Err(approval.grant.credential);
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
    ) -> (Result<Tokens, Refusal>, Vec<Credential>) {
        let mut state = self.lock();
        let Some(pending) = state.codes.remove(&hash(code)) else {
            // A code that comes back ends its connection (RFC 9700, 4.14.2), but only when the
            // client and the verifier are its own: a reloaded page must not end a new one.
            let replayed = state
                .grants
                .iter()
                .find(|(_, entry)| {
                    let origin = &entry.origin;
                    origin.code == hash(code)
                        && origin.client == client
                        && origin.redirect == redirect
                        && pkce(verifier, &origin.challenge)
                        && origin.exchanged.elapsed() > self.retry
                })
                .map(|(id, _)| *id);
            let ended = replayed
                .and_then(|id| state.end(&id))
                .map(|grant| grant.credential.clone());
            return (
                Err(invalid_grant("The authorization code is unknown or used.")),
                ended.into_iter().collect(),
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
            return (Err(invalid_grant(message)), vec![approval.grant.credential]);
        }
        let ended = state.trim(&approval.grant.account);
        let id = hash(&token());
        state.grants.insert(
            id,
            Entry {
                grant: Arc::new(approval.grant),
                used: Instant::now(),
                origin: Origin {
                    code: hash(code),
                    client: approval.client,
                    redirect: approval.redirect,
                    challenge: approval.challenge,
                    exchanged: Instant::now(),
                },
                family: Zeroizing::new(token()),
                spent: None,
            },
        );
        (Ok(issue(&mut state, id)), ended)
    }

    /// The grant of a refresh token, so the caller can check its session before [`Self::refresh`].
    pub fn holder(&self, refresh: &str) -> Option<(Hash, Arc<Grant>)> {
        let state = self.lock();
        let id = *state.refresh.get(&hash(refresh))?;
        let entry = state.grants.get(&id)?;
        if entry.used.elapsed() > self.idle {
            return None;
        }
        Some((id, Arc::clone(&entry.grant)))
    }

    /// Ends the grant that `refresh` was an earlier refresh token of, and returns its session:
    /// two hold the token, and one of them is not the client. The one exchanged last is
    /// forgiven for the retry time.
    pub fn replayed(&self, refresh: &str) -> Option<Credential> {
        let mut state = self.lock();
        let (family, _) = refresh.split_once('.')?;
        let spent = hash(refresh);
        if state.refresh.contains_key(&spent) {
            return None;
        }
        let (id, entry) = state
            .grants
            .iter()
            .find(|(_, entry)| hash(&entry.family) == hash(family))?;
        if let Some((last, at)) = entry.spent
            && last == spent
            && at.elapsed() <= self.retry
        {
            return None;
        }
        let id = *id;
        state.end(&id).map(|grant| grant.credential.clone())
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
        if entry.used.elapsed() > self.idle {
            return Err(invalid_grant("The refresh token is unknown or used."));
        }
        entry.used = Instant::now();
        entry.spent = Some((hash(refresh), Instant::now()));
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
        if now.duration_since(entry.used) > self.idle {
            return None;
        }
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
    let family = state
        .grants
        .get(&id)
        .map_or_else(token, |entry| entry.family.to_string());
    let tokens = Tokens {
        access: token(),
        refresh: format!("{family}.{}", token()),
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
            credential: Credential {
                token: Zeroizing::new("session".into()),
                read_only: false,
            },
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
    fn a_spent_token_or_code_that_comes_back_ends_the_connection() {
        let redirect = "https://client.example/callback";
        let authority = Authority::with_limits(IDLE, Duration::ZERO);
        let code = approve(&authority, "a");
        let tokens = authority
            .exchange(&code, "a", redirect, VERIFIER)
            .0
            .expect("tokens");
        let fresh = authority.refresh(&tokens.refresh, "a").expect("refreshed");
        assert!(authority.replayed("never issued").is_none());
        assert!(authority.replayed(&tokens.refresh).is_some());
        assert!(authority.grant(&fresh.access).is_none());

        let code = approve(&authority, "a");
        let tokens = authority
            .exchange(&code, "a", redirect, VERIFIER)
            .0
            .expect("tokens");
        let wrong = VERIFIER.replace('d', "e");
        assert!(
            authority
                .exchange(&code, "a", redirect, &wrong)
                .1
                .is_empty()
        );
        assert!(authority.grant(&tokens.access).is_some());
        assert_eq!(
            authority.exchange(&code, "a", redirect, VERIFIER).1.len(),
            1
        );
        assert!(authority.grant(&tokens.access).is_none());

        // Within the retry time the connection stays.
        let patient = Authority::default();
        let code = approve(&patient, "a");
        let tokens = patient
            .exchange(&code, "a", redirect, VERIFIER)
            .0
            .expect("tokens");
        let fresh = patient.refresh(&tokens.refresh, "a").expect("refreshed");
        assert!(patient.replayed(&tokens.refresh).is_none());
        assert!(patient.grant(&fresh.access).is_some());
    }

    #[test]
    fn many_refreshes_do_not_hide_an_old_token() {
        let redirect = "https://client.example/callback";
        let authority = Authority::default();
        let code = approve(&authority, "a");
        let first = authority
            .exchange(&code, "a", redirect, VERIFIER)
            .0
            .expect("tokens");
        let mut current = authority.refresh(&first.refresh, "a").expect("refreshed");
        for _ in 0..100 {
            current = authority.refresh(&current.refresh, "a").expect("refreshed");
        }
        assert!(authority.replayed(&current.refresh).is_none());
        assert!(authority.replayed(&first.refresh).is_some());
        assert!(authority.grant(&current.access).is_none());
    }

    #[test]
    fn an_unused_connection_stops_working_before_any_sweep() {
        let authority = Authority::with_limits(Duration::ZERO, RETRY);
        let redirect = "https://client.example/callback";
        let code = approve(&authority, "a");
        let tokens = authority
            .exchange(&code, "a", redirect, VERIFIER)
            .0
            .expect("tokens");
        assert!(authority.grant(&tokens.access).is_none());
        assert!(authority.holder(&tokens.refresh).is_none());
        assert!(authority.refresh(&tokens.refresh, "a").is_err());
        assert_eq!(authority.sweep().len(), 1);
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
