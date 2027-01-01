//! The portal owns an account's pin preference. App visibility is checked by the catalogue.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::CACHE_CONTROL;
use headquarter_contracts::apps::{
    AppPinEnvelopeDto, AppPinPreferenceDto, AppPinRevision, SaveAppPinPreference,
};
use headquarter_contracts::{DetailsResponse, ErrorResponse};
use headquarter_core::{DomainError, Level, PinEnvelope};
use headquarter_middleware::vault::{VaultAccount, is_vault_encoding};
use headquarter_middleware::{HttpError, JsonBody, RsAuth, guard};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::config::AppState;

const MAX_CIPHERTEXT: usize = 96 * 1024;
const NO_STORE: [(axum::http::HeaderName, &str); 1] = [(CACHE_CONTROL, "no-store")];
type Private<T> = (
    [(axum::http::HeaderName, &'static str); 1],
    Json<DetailsResponse<T>>,
);

pub(super) fn router(auth: &RsAuth) -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get, save))
        .routes(routes!(finish))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_CIPHERTEXT + 1024))
        .layer(guard(auth, Level::User))
}

#[utoipa::path(
    get,
    path = "/api/v1/app-pin-preference",
    tag = "apps",
    responses(
        (status = OK, description = "The signed-in owner’s preference", body = DetailsResponse<AppPinPreferenceDto>),
        (status = UNAUTHORIZED, body = ErrorResponse)
    )
)]
async fn get(
    State(state): State<AppState>,
    user: VaultAccount,
) -> Result<Private<AppPinPreferenceDto>, HttpError> {
    let account = user.id();
    let preference = state.apps.pin_preference(account).await?;
    Ok(private(AppPinPreferenceDto {
        revision: preference.revision,
        encrypted: preference.encrypted,
        envelope: preference.envelope.map(|record| AppPinEnvelopeDto {
            version: record.version,
            epoch: record.epoch,
            kid: record.kid,
            sealed: record.sealed,
        }),
        legacy_pins: preference.legacy_pins,
    }))
}

#[utoipa::path(
    put,
    path = "/api/v1/app-pin-preference",
    tag = "apps",
    request_body = SaveAppPinPreference,
    responses(
        (status = OK, description = "The saved envelope's revision", body = DetailsResponse<AppPinRevision>),
        (status = UNAUTHORIZED, body = ErrorResponse),
        (status = CONFLICT, body = ErrorResponse)
    )
)]
async fn save(
    State(state): State<AppState>,
    user: VaultAccount,
    JsonBody(input): JsonBody<SaveAppPinPreference>,
) -> Result<Private<AppPinRevision>, HttpError> {
    let record = input.envelope;
    if input.revision < 0 || record.version != 1 || record.epoch < 1 {
        return Err(
            DomainError::validation("The pin preference format or revision is invalid.").into(),
        );
    }
    if record.sealed.is_empty()
        || record.sealed.len() > MAX_CIPHERTEXT
        || !is_vault_encoding(&record.sealed)
    {
        return Err(DomainError::validation("The sealed app pins are invalid.")
            .with_field("sealed")
            .into());
    }
    user.admit_key(&state.auth, &record.kid, record.epoch)
        .await?;
    let envelope = PinEnvelope {
        version: record.version,
        epoch: record.epoch,
        kid: record.kid,
        sealed: record.sealed,
    };
    let revision = state
        .apps
        .save_pin_envelope(user.id(), input.revision, input.encrypted, &envelope)
        .await?
        .ok_or_else(conflict)?;
    Ok(private(AppPinRevision { revision }))
}

#[utoipa::path(
    post,
    path = "/api/v1/app-pin-preference/confirm",
    tag = "apps",
    request_body = AppPinRevision,
    responses(
        (status = NO_CONTENT, description = "The confirmed preference replaced the plaintext pins"),
        (status = UNAUTHORIZED, body = ErrorResponse),
        (status = CONFLICT, body = ErrorResponse)
    )
)]
async fn finish(
    State(state): State<AppState>,
    user: VaultAccount,
    JsonBody(input): JsonBody<AppPinRevision>,
) -> Result<StatusCode, HttpError> {
    let account = user.id();
    let preference = state.apps.pin_preference(account).await?;
    if preference.revision != input.revision {
        return Err(conflict());
    }
    let record = preference.envelope.ok_or_else(conflict)?;
    if preference.encrypted {
        return Ok(StatusCode::NO_CONTENT);
    }
    user.admit_key(&state.auth, &record.kid, record.epoch)
        .await?;
    if !state
        .apps
        .finish_pin_migration(account, input.revision, &record.kid, record.epoch)
        .await?
    {
        return Err(conflict());
    }
    Ok(StatusCode::NO_CONTENT)
}

fn private<T>(data: T) -> Private<T> {
    (NO_STORE, Json(DetailsResponse { data }))
}

fn conflict() -> HttpError {
    status(
        StatusCode::CONFLICT,
        "The app pins changed. Reload them and try again.",
        "APP_PINS_CONFLICT",
    )
}

fn status(status: StatusCode, message: &str, code: &str) -> HttpError {
    HttpError::Status {
        status,
        body: Box::new(ErrorResponse::new(message, code)),
    }
}
