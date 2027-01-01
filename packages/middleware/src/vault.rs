//! Headquarter uses vaults for device-only pin encryption. RSAuth still validates and applies
//! slot changes, but a device-only vault cannot be opened to the hub through the portal API.

use axum::body::{Body, to_bytes};
use axum::extract::{FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use headquarter_contracts::ErrorResponse;

use rsauth::contracts::ChangeVaultRequest;
use rsauth::{AuthUser, RsAuth, admit, base64url};
use uuid::Uuid;

use crate::HttpError;

/// The session owner for a vault-backed preference. Personal access tokens cannot read or edit it.
pub struct VaultAccount(AuthUser);

impl<S: Send + Sync> FromRequestParts<S> for VaultAccount {
    type Rejection = HttpError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let user = AuthUser::from_request_parts(parts, state)
            .await
            .map_err(|error| HttpError::Auth(Box::new(error)))?;
        user.require_sign_in()
            .map_err(|error| HttpError::Auth(Box::new(error.into())))?;
        Ok(Self(user))
    }
}

impl VaultAccount {
    pub fn id(&self) -> Uuid {
        self.0.user_id.as_uuid()
    }

    /// Check the current key against the owner's public RSAuth vault API before an app write.
    pub async fn admit_key(&self, auth: &RsAuth, kid: &str, epoch: i64) -> Result<(), HttpError> {
        let vault = auth
            .vault()
            .get(&self.0)
            .await
            .map_err(|error| HttpError::Auth(Box::new(error.into())))?;
        if vault.server_can_open() {
            return Err(conflict(
                "Close server access to the vault before encrypting pins.",
                "APP_PINS_SERVER_KEY",
            ));
        }
        let current = vault.status();
        admit(Some(&current), Some(kid))
            .map_err(|error| conflict(&error.to_string(), error.code()))?;
        if current.epoch != epoch {
            return Err(conflict(
                "The vault changed. Reload it and try again.",
                "APP_PINS_VAULT_CHANGED",
            ));
        }
        Ok(())
    }
}

pub fn is_vault_encoding(value: &str) -> bool {
    base64url::decode(value).is_some()
}

fn conflict(message: &str, code: &str) -> HttpError {
    HttpError::Status {
        status: StatusCode::CONFLICT,
        body: Box::new(ErrorResponse::new(message, code)),
    }
}

pub async fn device_only_vault(request: Request, next: Next) -> Result<Response, HttpError> {
    if request.method() != Method::PATCH || request.uri().path() != "/auth/vault" {
        return Ok(next.run(request).await);
    }
    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, 1024 * 1024)
        .await
        .map_err(|_| HttpError::Status {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            body: Box::new(ErrorResponse::new(
                "The vault change is too large.",
                "BODY_TOO_LARGE",
            )),
        })?;
    if axum::Json::<ChangeVaultRequest>::from_bytes(&bytes)
        .is_ok_and(|axum::Json(change)| change.server_key.is_some())
    {
        return Err(HttpError::Status {
            status: StatusCode::FORBIDDEN,
            body: Box::new(ErrorResponse::new(
                "Headquarter vaults use device-held keys for app pins.",
                "VAULT_DEVICE_ONLY",
            )),
        });
    }
    Ok(next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await)
}
