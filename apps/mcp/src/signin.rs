//! Password sign-in over OPAQUE (rsauth ADR-011) for `headquarter-mcp login` and the sign-in page
//! of the HTTP transport. The password never leaves this process: the API gets a blinded request
//! and then a proof. The key stretching (Argon2id) runs on the blocking pool, so a sign-in never
//! stalls the HTTP transport's other requests.

use std::net::IpAddr;

use hyper::Method;
use rsauth::base64url::{decode, encode};
use rsauth::bind_to_server;
use rsauth::opaque::{ClientError, Login};
use serde_json::json;
use zeroize::Zeroizing;

use crate::client::Answer;
use crate::client::{Caller, Server};
use crate::error::{McpError, McpResult};

pub enum PasswordStep {
    Session(Zeroizing<String>),
    Code(Zeroizing<String>),
    Portal,
}

/// Signs in with `username` and `password` and returns the session token. `agent` is the user
/// agent the account's session list shows for the new session.
pub async fn password(
    server: &Server,
    username: &str,
    password: &str,
    agent: &str,
    visitor: Option<IpAddr>,
) -> McpResult<Zeroizing<String>> {
    match password_step(server, username, password, agent, visitor).await? {
        PasswordStep::Session(token) => Ok(token),
        _ => Err(McpError::SecondStep),
    }
}

pub async fn password_step(
    server: &Server,
    username: &str,
    password: &str,
    agent: &str,
    visitor: Option<IpAddr>,
) -> McpResult<PasswordStep> {
    let secret = Zeroizing::new(password.to_owned());
    let (login, request) = stretch(move || Login::start(&secret)).await?;
    let body = json!({ "username": username, "credentialRequest": encode(&request) });
    let started = server
        .send_as(
            Method::POST,
            "api/auth/opaque/login/start",
            &[],
            None,
            Some(&body),
            Caller { agent, visitor },
        )
        .await?;
    if !started.ok() {
        return Err(started.error());
    }
    let data = &started.body["data"];
    let (Some(state), Some(response)) = (
        data["login"].as_str(),
        data["credentialResponse"].as_str().and_then(decode),
    ) else {
        return Err(McpError::Refused(
            "the sign-in answer is not an OPAQUE credential response".into(),
        ));
    };
    let secret = Zeroizing::new(password.to_owned());
    let finished = stretch(move || login.finish(&secret, &response)).await?;
    // Made for this hub (rsauth ADR-027), so that no other server can pass the sign-in on.
    let proof = bind_to_server(server.hub(), &encode(&finished.session_key))
        .map_err(|_| McpError::Refused("The hub address is not a valid sign-in origin.".into()))?;
    let body = json!({
        "login": state,
        "credentialFinalization": encode(&finished.finalization),
        "serverProof": proof,
    });
    let answer = server
        .send_as(
            Method::POST,
            "api/auth/opaque/login/finish",
            &[],
            None,
            Some(&body),
            Caller { agent, visitor },
        )
        .await?;
    if answer.status == 202 {
        let step = &answer.body["data"];
        let supports_code = step["factors"].as_array().is_some_and(|factors| {
            factors
                .iter()
                .any(|factor| matches!(factor.as_str(), Some("totp" | "recovery_code")))
        });
        if step["status"].as_str() == Some("mfa_required") && supports_code {
            let challenge = step["challenge"].as_str().ok_or_else(|| {
                McpError::Refused("the second sign-in step has no challenge".into())
            })?;
            return Ok(PasswordStep::Code(Zeroizing::new(challenge.to_owned())));
        }
        return Ok(PasswordStep::Portal);
    }
    if !answer.ok() {
        return Err(match answer.error() {
            McpError::Expired => wrong(),
            other => other,
        });
    }
    session(&answer).map(PasswordStep::Session)
}

pub async fn verify_code(
    server: &Server,
    challenge: &str,
    code: &str,
    agent: &str,
) -> McpResult<Zeroizing<String>> {
    let body = json!({ "challenge": challenge, "code": code.trim() });
    let answer = server
        .send_as(
            Method::POST,
            "api/auth/mfa/verify",
            &[],
            None,
            Some(&body),
            Caller {
                agent,
                visitor: None,
            },
        )
        .await?;
    if answer.status == 401 {
        return Err(McpError::Usage(
            "The sign-in code could not be verified. Run `headquarter-mcp login` to try again."
                .into(),
        ));
    }
    if !answer.ok() {
        return Err(answer.error());
    }
    session(&answer)
}

fn session(answer: &Answer) -> McpResult<Zeroizing<String>> {
    answer.body["data"]["token"]
        .as_str()
        .map(|token| Zeroizing::new(token.to_owned()))
        .ok_or_else(|| McpError::Refused("the sign-in answer has no token".into()))
}

/// Converts the interactive session to a read credential and ends the temporary session.
pub async fn read_credential(
    server: &Server,
    interactive: &str,
    name: &str,
) -> McpResult<Zeroizing<String>> {
    let body = json!({ "name": name, "scopes": ["read"], "expiresInDays": 1 });
    let result = server
        .send(
            Method::POST,
            "api/auth/read-credentials",
            &[],
            Some(interactive),
            Some(&body),
        )
        .await
        .and_then(|answer| match answer.status {
            201 => session(&answer),
            404 => Err(McpError::Usage(
                "An administrator must enable AUTH_READ_CREDENTIALS on the Headquarter server."
                    .into(),
            )),
            _ => Err(answer.error()),
        });
    if let Err(error) = sign_out(server, interactive).await {
        if let Ok(credential) = result {
            let _ = end_credential(server, &credential, true).await;
        }
        return Err(error);
    }
    result
}

/// Read-only clients use the server's separate scoped identity route.
pub async fn account(server: &Server, token: &str, read_only: bool) -> McpResult<Answer> {
    server
        .send(Method::GET, account_path(read_only), &[], Some(token), None)
        .await
}

pub(crate) fn account_path(read_only: bool) -> &'static str {
    if read_only {
        "api/mcp/v1/me"
    } else {
        "api/auth/me"
    }
}

pub async fn end_credential(server: &Server, token: &str, read_only: bool) -> McpResult<()> {
    if !read_only {
        return sign_out(server, token).await;
    }
    let answer = server
        .send(
            Method::DELETE,
            "api/auth/read-credentials/current",
            &[],
            Some(token),
            None,
        )
        .await?;
    if answer.status == 204 || answer.status == 401 {
        return Ok(());
    }
    Err(answer.error())
}

/// Ends the session on the server. A session the server no longer knows is ended too.
pub async fn sign_out(server: &Server, token: &str) -> McpResult<()> {
    let answer = server
        .send(Method::POST, "api/auth/logout", &[], Some(token), None)
        .await?;
    if answer.ok() || answer.status == 401 {
        return Ok(());
    }
    Err(answer.error())
}

/// Runs an OPAQUE client step on the blocking pool.
async fn stretch<T: Send + 'static>(
    step: impl FnOnce() -> Result<T, ClientError> + Send + 'static,
) -> McpResult<T> {
    tokio::task::spawn_blocking(step)
        .await
        .map_err(|_| McpError::Internal("the OPAQUE client stopped".into()))?
        .map_err(|error| match error {
            ClientError::Rejected => wrong(),
            ClientError::Malformed => {
                McpError::Refused("the server's OPAQUE message is malformed".into())
            }
            _ => McpError::Internal("the OPAQUE client failed".into()),
        })
}

fn wrong() -> McpError {
    McpError::Usage("Wrong username or password. If this is a new device, try a device you have signed in on before or ask an administrator for help.".into())
}
