//! Live, owner-authorized firewall policy and retained Activity reads.

use std::path::Path;
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, State, rejection::JsonRejection};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use headquarter_contracts::{
    DetailsResponse, ErrorResponse, FirewallPolicyCoverageDto, FirewallPolicyCoverageReasonDto,
    FirewallPolicyDto, FirewallPolicyImageRuleDto, FirewallPolicyModeDto,
    FirewallPolicyNetworksDto, FirewallPolicyRevisionsDto, FirewallPolicyRuleDestinationsDto,
    FirewallPolicyRuleDto, FirewallPolicyRuntimeDto, FirewallPolicySnapshotDto,
    FirewallPolicyTargetDto, FirewallPolicyTargetKindDto, FirewallPolicyWorkloadDto,
};
use headquarter_core::{Device, DomainError, FirewallReadAuthorization, FirewallReadKind, Level};
use headquarter_middleware::{HttpError, Identity, JsonBody, PathParams, QueryParams, Session};
use headquarter_protocol::FirewallRead;
use headquarter_protocol::firewall_activity::{
    ActivityProjection, ActivityQuery, FirewallActivityResult,
};
use headquarter_protocol::firewall_management::{PolicyPreviewOutcome, PolicyRulePreview};
use headquarter_protocol::firewall_policy::{
    FirewallPolicyResult, PolicyCoverage, PolicyCoverageReason, PolicyMode, PolicyRuntime,
    PolicySnapshot, PolicyTarget, PolicyTargetKind,
};

use tokio::time::Instant;
use uuid::Uuid;

use crate::config::{AppState, FirewallWorker};
use crate::helpers::firewall_management;
use crate::helpers::firewall_reads::{
    ActivityReject, ActivityRequest, DeviceStamp, LiveDelivery, ReadUnavailable, ScopedActivity,
};
use crate::helpers::firewall_worker::{
    self, ActivityAvailability, ActivityInput, ActivityResponse, ActivityResult,
    WorkerActivityIngress,
};
use crate::routes::devices::parse;

#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(super) struct ReadRefresh {
    /// Fetch full current rules and workloads without offering an existing cache stamp.
    #[serde(default)]
    pub(super) refresh: bool,
}

#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(super) struct ReadPolicy {
    #[serde(default)]
    refresh: bool,
    /// Include destination fields with an interactive session and Policy destination consent.
    #[serde(default, rename = "withDestinations")]
    with_destinations: bool,
    /// Keep a short-lived binding catalogue for this interactive session's container history.
    #[serde(default, rename = "containerBindings")]
    container_bindings: bool,
}

#[utoipa::path(
    post,
    path = "/api/v1/devices/{deviceId}/firewall/policy",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id"), ReadPolicy),
    responses(
        (status = OK, description = "One live policy snapshot or unavailability", body = DetailsResponse<FirewallPolicyDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "No current policy read authorization", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse)
    )
)]
pub(super) async fn policy(
    State(state): State<AppState>,
    Identity(caller): Identity,
    session: Session,
    PathParams(device_id): PathParams<String>,
    QueryParams(query): QueryParams<ReadPolicy>,
    headers: HeaderMap,
) -> Result<Response, HttpError> {
    let deadline = Instant::now() + Duration::from_millis(FirewallRead::MAX_BUDGET_MS.into());
    let id = parse(&device_id)?;
    let forwarder = match &state.config.firewall_worker {
        FirewallWorker::Forwarder(_) if query.with_destinations => {
            return Err(DomainError::forbidden(
                "Policy with destinations must be requested from the poll owner.",
            )
            .into());
        }
        FirewallWorker::Forwarder(socket) => Some(socket),
        _ => None,
    };
    let binding = session
        .binding(&state.auth)
        .await
        .ok()
        .filter(|(current, _)| *current == caller);
    let authorize = async || {
        let current = match binding {
            Some(binding) => session.binding(&state.auth).await? == binding,
            None => session.caller(&state.auth).await? == caller,
        };
        if !current || !caller.reaches(Level::Administrator) {
            return Err(DomainError::forbidden("Administrator access is required."));
        }
        let authority = state
            .devices
            .authorize_firewall_read(&caller, id, FirewallReadKind::Policy)
            .await?;
        if query.container_bindings && !state.config.palladium.enabled {
            return Err(DomainError::forbidden(
                "Container firewall integration is disabled.",
            ));
        }
        if query.container_bindings && binding.is_none() {
            return Err(DomainError::forbidden(
                "Container bindings require an interactive session.",
            ));
        }
        if query.with_destinations && (binding.is_none() || !authority.destinations) {
            return Err(DomainError::forbidden(
                "Policy destinations require an interactive session and Policy destination access.",
            ));
        }
        if binding.is_none() && caller.id() != Some(authority.owner) {
            return Err(DomainError::forbidden(
                "Delegated firewall policy reads require an interactive session.",
            ));
        }
        let device = state.devices.get(&caller, id).await?;
        Ok((
            granted_device(&device, authority),
            state.telemetry.online(&device),
        ))
    };
    let (granted, online) = authorize().await?;
    if let Some(socket) = forwarder {
        let data = match (granted, headers.get(AUTHORIZATION).cloned()) {
            (Some((stamp, authority)), Some(authorization)) => {
                let result = firewall_worker::forward_policy(
                    socket,
                    id,
                    query.refresh,
                    query.container_bindings,
                    authorization,
                    deadline,
                )
                .await;
                // The owner revalidates the session and Policy grant before releasing data.
                match result {
                    Ok(Some(data))
                        if state.polls.firewall.authority_current_now(authority)
                            && Instant::now() < deadline =>
                    {
                        data
                    }
                    Err(_) | Ok(Some(_))
                        if Instant::now() >= deadline
                            && authorize().await?.0 == Some((stamp, authority)) =>
                    {
                        FirewallPolicyDto::TimedOut
                    }
                    _ => FirewallPolicyDto::Unavailable,
                }
            }
            _ => FirewallPolicyDto::Unavailable,
        };
        return Ok(policy_response(data));
    }

    let data = if let Some((stamp, authority)) = granted {
        let session =
            binding.and_then(|(_, session)| caller.id().map(|account| (account, session)));
        match state.polls.firewall.start_policy(
            id,
            stamp,
            session,
            query.refresh || query.container_bindings,
            authority,
            query.with_destinations,
        ) {
            Ok(read) => {
                let mut delivery = read
                    .response_with_deadline(async || matches!(authorize().await, Ok((Some(current), _)) if current == (stamp, authority)))
                    .await;
                if let Ok(Some(delivery)) = delivery.as_mut() {
                    delivery.verify_valkey().await;
                }
                if authorize().await?.0 == Some((stamp, authority)) {
                    match delivery.and_then(|delivery| {
                        LiveDelivery::finish_before_deadline(delivery, |delivery| {
                            delivery.into_policy_result(authority, query.container_bindings)
                        })
                    }) {
                        Ok(result) => {
                            result.map_or(FirewallPolicyDto::Unavailable, firewall_policy_dto)
                        }
                        Err(_) => FirewallPolicyDto::TimedOut,
                    }
                } else {
                    FirewallPolicyDto::Unavailable
                }
            }
            Err(ReadUnavailable::UnsupportedAgent) => FirewallPolicyDto::UnsupportedAgent,
            Err(ReadUnavailable::NoLocalPoll) if !online => FirewallPolicyDto::Offline,
            Err(_) => FirewallPolicyDto::Unavailable,
        }
    } else {
        FirewallPolicyDto::Unavailable
    };
    Ok(policy_response(data))
}

fn policy_response(data: FirewallPolicyDto) -> Response {
    (
        [(CACHE_CONTROL, "no-store")],
        Json(DetailsResponse { data }),
    )
        .into_response()
}

fn firewall_policy_dto(result: FirewallPolicyResult) -> FirewallPolicyDto {
    match result {
        FirewallPolicyResult::Available(value) => FirewallPolicyDto::Available(snapshot(value)),
        FirewallPolicyResult::Changed => FirewallPolicyDto::Changed,
        FirewallPolicyResult::Stopped => FirewallPolicyDto::Stopped,
        FirewallPolicyResult::Denied => FirewallPolicyDto::Denied,
        FirewallPolicyResult::Incompatible => FirewallPolicyDto::Incompatible,
        FirewallPolicyResult::Oversized => FirewallPolicyDto::Oversized,
        FirewallPolicyResult::Unavailable | FirewallPolicyResult::Unchanged => {
            FirewallPolicyDto::Unavailable
        }
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/devices/{deviceId}/firewall/policy/preview",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id")),
    responses(
        (status = OK, description = "Transient rule preview or an unavailable result"),
        (status = BAD_REQUEST, description = "Invalid preview", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "No current firewall management authorization", body = ErrorResponse)
    )
)]
pub(super) async fn preview(
    State(state): State<AppState>,
    Identity(caller): Identity,
    session: Session,
    PathParams(device_id): PathParams<String>,
    query: Result<Json<PolicyRulePreview>, JsonRejection>,
) -> Result<Response, HttpError> {
    let id = parse(&device_id)?;
    // Serde diagnostics can include values from the rule under preview.
    let Json(query) = query.map_err(preview_rejection)?;
    if !query.valid() {
        return Err(DomainError::validation("The firewall rule preview is invalid.").into());
    }
    let authorize = async || {
        let binding =
            firewall_management::authorize(&state.devices, &state.auth, &session, &caller, id)
                .await?;
        let device = state.devices.get(&caller, id).await?;
        Ok::<_, DomainError>(DeviceStamp::eligible(&device).map(|stamp| (stamp, binding)))
    };
    let data = if let Some((stamp, binding)) = authorize().await? {
        match state
            .polls
            .firewall
            .start_preview(id, stamp, binding, query)
        {
            Ok(read) => {
                let delivery = read.response(async || matches!(authorize().await, Ok(Some(current)) if current == (stamp, binding))).await;
                if let Some((current_stamp, current_binding)) = authorize().await? {
                    delivery
                        .and_then(|delivery| {
                            delivery.into_preview_result(current_stamp, current_binding)
                        })
                        .unwrap_or(PolicyPreviewOutcome::Unavailable)
                } else {
                    PolicyPreviewOutcome::Unavailable
                }
            }
            Err(ReadUnavailable::UnsupportedAgent) => PolicyPreviewOutcome::Unsupported,
            Err(_) => PolicyPreviewOutcome::Unavailable,
        }
    } else {
        PolicyPreviewOutcome::Unavailable
    };
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(DetailsResponse { data }),
    )
        .into_response())
}

fn preview_rejection(rejection: JsonRejection) -> HttpError {
    let status = rejection.status();
    let (message, code) = match status {
        StatusCode::PAYLOAD_TOO_LARGE => ("Request body is too large.", "PAYLOAD_TOO_LARGE"),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => (
            "Request body must be JSON (Content-Type: application/json).",
            "UNSUPPORTED_MEDIA_TYPE",
        ),
        _ => return DomainError::validation("The firewall rule preview is invalid.").into(),
    };
    HttpError::Status {
        status,
        body: Box::new(ErrorResponse::new(message, code)),
    }
}

fn granted_device(
    device: &Device,
    authority: FirewallReadAuthorization,
) -> Option<(DeviceStamp, FirewallReadAuthorization)> {
    if device.owner != Some(authority.owner) || device.revision != authority.device_revision {
        return None;
    }
    DeviceStamp::eligible(device).map(|stamp| (stamp, authority))
}

macro_rules! convert_enum {
    ($name:ident, $from:ident, $to:ident, $($variant:ident),+) => {
        fn $name(value: $from) -> $to {
            match value { $($from::$variant => $to::$variant),+ }
        }
    };
}

convert_enum!(
    target_kind,
    PolicyTargetKind,
    FirewallPolicyTargetKindDto,
    Application,
    Container
);
convert_enum!(
    mode,
    PolicyMode,
    FirewallPolicyModeDto,
    Allow,
    Block,
    Limit,
    Except
);
convert_enum!(
    coverage,
    PolicyCoverage,
    FirewallPolicyCoverageDto,
    Active,
    Inactive,
    Unsupported,
    Offline
);
convert_enum!(
    runtime,
    PolicyRuntime,
    FirewallPolicyRuntimeDto,
    Docker,
    Podman
);
convert_enum!(
    reason,
    PolicyCoverageReason,
    FirewallPolicyCoverageReasonDto,
    FirstPacketUnverified,
    ContainerStopped,
    RuntimeOffline,
    MissingContainer,
    RepairBinding,
    Unbound
);

fn target(value: PolicyTarget) -> FirewallPolicyTargetDto {
    FirewallPolicyTargetDto {
        kind: target_kind(value.kind),
        id: value.id,
    }
}

fn snapshot(value: PolicySnapshot) -> FirewallPolicySnapshotDto {
    FirewallPolicySnapshotDto {
        revisions: FirewallPolicyRevisionsDto {
            rules_revision: value.revisions.rules_revision,
            status_revision: value.revisions.status_revision,
            inventory_revision: value.revisions.inventory_revision,
        },
        policy_version: value.policy_version,
        saved_policy_version: value.saved_policy_version,
        with_destinations: value.with_destinations,
        rules: value
            .rules
            .into_iter()
            .map(|row| FirewallPolicyRuleDto {
                target: target(row.target),
                saved_mode: row.saved_mode.map(mode),
                effective_mode: row.effective_mode.map(mode),
                coverage: coverage(row.coverage),
                pending: row.pending,
                reason: row.reason.map(reason),
                destinations: row
                    .destinations
                    .map(|fields| FirewallPolicyRuleDestinationsDto {
                        saved_sites: fields.saved_sites,
                        effective_sites: fields.effective_sites,
                        saved_networks: fields.saved_networks.map(|networks| {
                            FirewallPolicyNetworksDto {
                                wifi: networks.wifi,
                                mobile: networks.mobile,
                            }
                        }),
                        saved_skip_exit: fields.saved_skip_exit,
                    }),
            })
            .collect(),
        image_rules: value
            .image_rules
            .into_iter()
            .map(|row| FirewallPolicyImageRuleDto {
                repository: row.repository,
                saved_mode: row.saved_mode.map(mode),
                pending: row.pending,
                saved_sites: row.saved_sites,
            })
            .collect(),
        workloads: value
            .workloads
            .into_iter()
            .map(|row| FirewallPolicyWorkloadDto {
                target: target(row.target),
                display_name: row.display_name,
                runtime: row.runtime.map(runtime),
                instance: row.instance,
                owner_uid: row.owner_uid,
                incarnation: row.incarnation,
                coverage: row.coverage.map(coverage),
                reason: row.reason.map(reason),
            })
            .collect(),
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/devices/{deviceId}/firewall/activity",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id")),
    request_body = ActivityInput,
    responses(
        (status = OK, description = "The live Activity result and any next receipt", body = DetailsResponse<ActivityResponse>),
        (status = BAD_REQUEST, description = "Invalid operation or receipt", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "No current Activity read authorization", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse)
    )
)]
pub(super) async fn activity(
    State(state): State<AppState>,
    Identity(caller): Identity,
    session: Session,
    PathParams(device_id): PathParams<String>,
    headers: HeaderMap,
    worker_ingress: Option<Extension<WorkerActivityIngress>>,
    JsonBody(input): JsonBody<ActivityInput>,
) -> Result<Response, HttpError> {
    let deadline = Instant::now() + Duration::from_millis(FirewallRead::MAX_BUDGET_MS.into());
    let id = parse(&device_id)?;
    let (signed_in, session_id) = session.binding(&state.auth).await?;
    if signed_in != caller || !caller.reaches(Level::Administrator) {
        return Err(DomainError::forbidden("Administrator access is required.").into());
    }
    let account = caller
        .id()
        .ok_or_else(|| DomainError::forbidden("An account is required."))?;
    let scoped = input.container.is_some();
    if scoped && !state.config.palladium.enabled {
        return Err(DomainError::forbidden("Container firewall integration is disabled.").into());
    }
    if input
        .container
        .as_ref()
        .is_some_and(|binding| !binding.valid())
    {
        return Err(DomainError::validation("The container binding is invalid.").into());
    }
    let authorize = async || {
        if session.binding(&state.auth).await? != (caller, session_id) {
            return Err(DomainError::forbidden(
                "Your session has ended. Sign in again.",
            ));
        }
        let authority = state
            .devices
            .authorize_firewall_read(&caller, id, FirewallReadKind::Activity)
            .await?;
        let policy = if scoped {
            Some(
                state
                    .devices
                    .authorize_firewall_read(&caller, id, FirewallReadKind::Policy)
                    .await?,
            )
        } else {
            None
        };
        let device = state.devices.get(&caller, id).await?;
        let granted = granted_device(&device, authority)
            .filter(|_| {
                policy.is_none_or(|policy| {
                    policy.owner == authority.owner
                        && policy.device_revision == authority.device_revision
                        && policy.revision == authority.revision
                })
            })
            .map(|(stamp, authority)| (stamp, authority, policy));
        Ok((granted, state.telemetry.online(&device)))
    };
    if matches!(input.query, ActivityQuery::Start { .. }) == input.receipt.is_some() {
        return Err(DomainError::validation(
            "Start a view without a receipt and continue it with its latest receipt.",
        )
        .into());
    }
    let (granted, online) = authorize().await?;
    let Some((stamp, authority, policy)) = granted else {
        let result = if input.receipt.is_some() {
            FirewallActivityResult::CursorReset
        } else {
            FirewallActivityResult::Unavailable
        };
        return Ok(activity_response(None, result));
    };
    if matches!(
        &input.query,
        ActivityQuery::Start {
            projection: ActivityProjection::WithDestinations,
            ..
        }
    ) {
        if worker_ingress.is_some() || state.config.firewall_worker.is_forwarder() {
            return Err(DomainError::forbidden(
                "Activity with destinations must be requested from the poll owner.",
            )
            .into());
        }
        if !authority.destinations {
            return Err(destinations_denied().into());
        }
    }
    if let FirewallWorker::Forwarder(socket) = &state.config.firewall_worker {
        input
            .query
            .validate()
            .map_err(|_| invalid_activity_query())?;
        return Ok(forward_activity(
            &state,
            socket,
            id,
            &headers,
            &input,
            (authority, policy),
            deadline,
        )
        .await);
    }
    let receipt = input.receipt;
    let repeat = matches!(input.query, ActivityQuery::RepeatFirst {});
    let container = match input.container {
        Some(selection) => Some(ScopedActivity {
            selection,
            policy: policy.ok_or_else(|| {
                DomainError::forbidden("Container history requires Policy access.")
            })?,
        }),
        None => None,
    };
    let request = ActivityRequest {
        caller: account,
        session: session_id,
        authority,
        receipt: input.receipt,
        query: input.query,
        container,
    };
    let read = if worker_ingress.is_some() {
        state
            .polls
            .firewall
            .start_redacted_activity(id, stamp, request)
    } else {
        state.polls.firewall.start_activity(id, stamp, request)
    };
    let read = match read {
        Ok(read) => read,
        Err(ActivityReject::Invalid) => return Err(invalid_activity_query().into()),
        Err(ActivityReject::Denied) => {
            return Err(destinations_denied().into());
        }
        Err(ActivityReject::Reset) => {
            return Ok(activity_response(None, FirewallActivityResult::CursorReset));
        }
        Err(ActivityReject::ReplayMiss) => {
            return Ok(activity_response(
                receipt,
                FirewallActivityResult::Unavailable,
            ));
        }
        Err(ActivityReject::Read(error)) => {
            let result = match error {
                ReadUnavailable::UnsupportedAgent => {
                    ActivityResult::Availability(ActivityAvailability::UnsupportedAgent)
                }
                ReadUnavailable::NoLocalPoll if !online => {
                    ActivityResult::Availability(ActivityAvailability::Offline)
                }
                _ => FirewallActivityResult::Unavailable.into(),
            };
            return Ok(activity_response(None, result));
        }
    };
    let mut delivery = read
        .response(async || matches!(authorize().await, Ok((Some(current), _)) if current == (stamp, authority, policy)))
        .await;
    if let Some(delivery) = delivery.as_mut() {
        delivery.verify_valkey().await;
    }
    let unchanged = authorize().await?.0 == Some((stamp, authority, policy));
    if unchanged
        && let Some(delivery) =
            delivery.and_then(|delivery| delivery.into_activity_result(authority))
    {
        return Ok(activity_response(delivery.receipt, delivery.result));
    }
    let lost = receipt.is_some_and(|receipt| {
        !unchanged
            || !state
                .polls
                .firewall
                .has_activity_receipt(id, stamp, account, session_id, receipt, authority)
    });
    let result = if lost {
        FirewallActivityResult::CursorReset
    } else {
        FirewallActivityResult::Unavailable
    };
    Ok(activity_response(
        receipt.filter(|_| repeat && !lost),
        result,
    ))
}

async fn forward_activity(
    state: &AppState,
    socket: &Path,
    id: Uuid,
    headers: &HeaderMap,
    input: &ActivityInput,
    (authority, policy): (FirewallReadAuthorization, Option<FirewallReadAuthorization>),
    deadline: Instant,
) -> Response {
    if let Some(authorization) = headers.get(AUTHORIZATION).cloned()
        && let Some(data) =
            firewall_worker::forward_activity(socket, id, authorization, input, deadline).await
        && state.polls.firewall.authority_current_now(authority)
        && policy.is_none_or(|policy| state.polls.firewall.authority_current_now(policy))
        && Instant::now() < deadline
    {
        return activity_envelope(data);
    }
    let result = if input.receipt.is_some() {
        // The owner may already have consumed the receipt when the reply is lost.
        FirewallActivityResult::CursorReset
    } else {
        FirewallActivityResult::Unavailable
    };
    activity_response(None, result)
}

fn invalid_activity_query() -> DomainError {
    DomainError::validation("The firewall activity filter or limit is invalid.")
}

fn destinations_denied() -> DomainError {
    DomainError::forbidden("The device owner has not granted destination visibility.")
}

fn activity_response(
    receipt: Option<headquarter_protocol::Secret>,
    result: impl Into<ActivityResult>,
) -> Response {
    activity_envelope(ActivityResponse {
        receipt,
        result: result.into(),
    })
}

fn activity_envelope(data: ActivityResponse) -> Response {
    (
        [(CACHE_CONTROL, "no-store")],
        Json(DetailsResponse { data }),
    )
        .into_response()
}
