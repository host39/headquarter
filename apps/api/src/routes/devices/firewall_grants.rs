//! Owner controls for delegated firewall reads on one device.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::CACHE_CONTROL;
use axum::response::{IntoResponse, Response};
use headquarter_contracts::{
    DetailsResponse, ErrorResponse, FirewallReadGrantDto, FirewallReadGrantsDto,
    FirewallReadScopeDto, SetFirewallReadGrantRequest,
};
use headquarter_core::{
    Caller, DomainError, FirewallReadGrantInput, FirewallReadScope, parse_rfc3339, rfc3339,
};
use headquarter_middleware::{HttpError, Identity, JsonBody, PathParams, QueryParams, Session};
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::config::AppState;
use crate::routes::devices::parse;

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(super) struct GrantRevisionQuery {
    /// The decimal revision returned by the latest grant list.
    revision: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/devices/{deviceId}/firewall/grants",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id")),
    responses(
        (status = OK, description = "The device's grant revision and grants", body = DetailsResponse<FirewallReadGrantsDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "The caller lacks an interactive sign-in or does not own the device", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "The device changed meanwhile", body = ErrorResponse)
    )
)]
pub(super) async fn list_firewall_grants(
    State(state): State<AppState>,
    Identity(caller): Identity,
    session: Session,
    PathParams(device_id): PathParams<String>,
) -> Result<Response, HttpError> {
    require_sign_in(&state, &session, &caller).await?;
    let grants = state
        .devices
        .firewall_read_grants(&caller, parse(&device_id)?)
        .await?;
    Ok(details(FirewallReadGrantsDto {
        revision: grants.revision.to_string(),
        grants: grants
            .entries
            .into_iter()
            .map(|grant| FirewallReadGrantDto {
                account_id: grant.grantee.to_string(),
                scope: FirewallReadScopeDto {
                    policy: grant.scope.policy,
                    activity: grant.scope.activity,
                    destinations: grant.scope.destinations,
                    policy_destinations: grant.scope.policy_destinations,
                    management: grant.scope.management,
                },
                issued_at: rfc3339(grant.issued_at),
                expires_at: grant.expires_at.map(rfc3339),
            })
            .collect(),
    }))
}

#[utoipa::path(
    put,
    path = "/api/v1/devices/{deviceId}/firewall/grants/{accountId}",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id"), ("accountId" = String, Path, description = "Recipient account id")),
    request_body = SetFirewallReadGrantRequest,
    responses(
        (status = OK, description = "The decimal grant revision after the edit", body = DetailsResponse<String>),
        (status = BAD_REQUEST, description = "Invalid revision, recipient, scope or expiry", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "The caller lacks an interactive sign-in or does not own the device", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "The device is ineligible or the grant revision changed", body = ErrorResponse)
    )
)]
pub(super) async fn set_firewall_grant(
    State(state): State<AppState>,
    Identity(caller): Identity,
    session: Session,
    PathParams((device_id, account_id)): PathParams<(String, String)>,
    JsonBody(input): JsonBody<SetFirewallReadGrantRequest>,
) -> Result<Response, HttpError> {
    require_sign_in(&state, &session, &caller).await?;
    let device = parse(&device_id)?;
    let expires_at = input
        .expires_at
        .as_deref()
        .map(|value| {
            parse_rfc3339(value).ok_or_else(|| {
                DomainError::validation("Use an RFC 3339 expiration time.").with_field("expiresAt")
            })
        })
        .transpose()?;
    let revision = state
        .devices
        .set_firewall_read_grant(
            &caller,
            device,
            revision(&input.revision)?,
            FirewallReadGrantInput {
                grantee: account(&account_id)?,
                scope: FirewallReadScope {
                    policy: input.scope.policy,
                    activity: input.scope.activity,
                    destinations: input.scope.destinations,
                    policy_destinations: input.scope.policy_destinations,
                    management: input.scope.management,
                },
                expires_at,
            },
        )
        .await?;
    state.polls.firewall.invalidate_granted_reads(device);
    Ok(details(revision.to_string()))
}

#[utoipa::path(
    delete,
    path = "/api/v1/devices/{deviceId}/firewall/grants/{accountId}",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id"), ("accountId" = String, Path, description = "Recipient account id"), GrantRevisionQuery),
    responses(
        (status = NO_CONTENT, description = "The grant is absent"),
        (status = BAD_REQUEST, description = "Invalid revision or recipient id", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "The caller lacks an interactive sign-in or does not own the device", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "The grant revision changed", body = ErrorResponse)
    )
)]
pub(super) async fn revoke_firewall_grant(
    State(state): State<AppState>,
    Identity(caller): Identity,
    session: Session,
    PathParams((device_id, account_id)): PathParams<(String, String)>,
    QueryParams(query): QueryParams<GrantRevisionQuery>,
) -> Result<Response, HttpError> {
    require_sign_in(&state, &session, &caller).await?;
    let device = parse(&device_id)?;
    let expected = revision(&query.revision)?;
    let current = state
        .devices
        .revoke_firewall_read_grant(&caller, device, expected, account(&account_id)?)
        .await?;
    if current != expected {
        state.polls.firewall.invalidate_granted_reads(device);
    }
    Ok(([(CACHE_CONTROL, "no-store")], StatusCode::NO_CONTENT).into_response())
}

async fn require_sign_in(
    state: &AppState,
    session: &Session,
    caller: &Caller,
) -> Result<(), DomainError> {
    let (signed_in, _) = session.binding(&state.auth).await?;
    if signed_in != *caller {
        return Err(DomainError::forbidden(
            "Your session has ended. Sign in again.",
        ));
    }
    Ok(())
}

fn details(data: impl serde::Serialize) -> Response {
    (
        [(CACHE_CONTROL, "no-store")],
        Json(DetailsResponse { data }),
    )
        .into_response()
}

fn account(value: &str) -> Result<Uuid, DomainError> {
    value
        .parse()
        .map_err(|_| DomainError::validation("Choose a valid account id.").with_field("accountId"))
}

fn revision(value: &str) -> Result<i64, DomainError> {
    value
        .parse::<i64>()
        .ok()
        .filter(|revision| *revision >= 0)
        .ok_or_else(|| {
            DomainError::validation("Use the current grant revision.").with_field("revision")
        })
}
