//! The hub's device listener key and its rotation (ADR-009, "Hub Key Rotation"). Administrator
//! only.
//!
//! Starting a rotation creates the next key and sends both pins to every agent with its settings.
//! Completing it switches the listener to the next key; agents that have not stored the new pin
//! (`behind`) must enroll again. Starting and completing at once is the emergency rotation after
//! a key leak.

use axum::Json;
use axum::extract::State;
use headquarter_contracts::{DetailsResponse, ErrorResponse, HubKeyDto};
use headquarter_core::{HubKey, Level};
use headquarter_middleware::{HttpError, Identity, RsAuth, guard};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::config::AppState;

pub fn router(auth: &RsAuth) -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_hub_key))
        .routes(routes!(start_rotation, cancel_rotation))
        .routes(routes!(complete_rotation))
        .layer(guard(auth, Level::Administrator))
}

type HubKeyResponse = Result<Json<DetailsResponse<HubKeyDto>>, HttpError>;

#[utoipa::path(
    get,
    path = "/api/v1/hub-key",
    tag = "devices",
    responses(
        (status = OK, description = "The current key, the next key during a rotation, and the devices behind", body = DetailsResponse<HubKeyDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse)
    )
)]
pub async fn get_hub_key(
    State(state): State<AppState>,
    Identity(caller): Identity,
) -> HubKeyResponse {
    Ok(respond(state.devices.hub_key(&caller).await?))
}

#[utoipa::path(
    post,
    path = "/api/v1/hub-key/rotation",
    tag = "devices",
    responses(
        (status = OK, description = "The next key exists; agents receive its pin", body = DetailsResponse<HubKeyDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "A rotation is already in progress", body = ErrorResponse)
    )
)]
pub async fn start_rotation(
    State(state): State<AppState>,
    Identity(caller): Identity,
) -> HubKeyResponse {
    let key = state.devices.start_hub_rotation(&caller).await?;
    state.polls.wake_all();
    Ok(respond(key))
}

#[utoipa::path(
    post,
    path = "/api/v1/hub-key/rotation/complete",
    tag = "devices",
    responses(
        (status = OK, description = "The listener serves the next key; devices behind must enroll again", body = DetailsResponse<HubKeyDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "No rotation is in progress", body = ErrorResponse)
    )
)]
pub async fn complete_rotation(
    State(state): State<AppState>,
    Identity(caller): Identity,
) -> HubKeyResponse {
    let key = state.devices.complete_hub_rotation(&caller).await?;
    state.polls.wake_all();
    Ok(respond(key))
}

#[utoipa::path(
    delete,
    path = "/api/v1/hub-key/rotation",
    tag = "devices",
    responses(
        (status = OK, description = "The next key is deleted", body = DetailsResponse<HubKeyDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "No rotation is in progress", body = ErrorResponse)
    )
)]
pub async fn cancel_rotation(
    State(state): State<AppState>,
    Identity(caller): Identity,
) -> HubKeyResponse {
    let key = state.devices.cancel_hub_rotation(&caller).await?;
    state.polls.wake_all();
    Ok(respond(key))
}

fn respond(key: HubKey) -> Json<DetailsResponse<HubKeyDto>> {
    Json(DetailsResponse {
        data: HubKeyDto {
            pin: key.pins.current.to_string(),
            fingerprint: key.pins.current.fingerprint(),
            next_pin: key.pins.next.map(|pin| pin.to_string()),
            next_fingerprint: key.pins.next.map(|pin| pin.fingerprint()),
            behind: key.behind.iter().map(ToString::to_string).collect(),
            announced: key.announced,
        },
    })
}
