//! The owner-administrator's one-shot live policy view.

use axum::Json;
use axum::extract::State;
use axum::http::header::CACHE_CONTROL;
use axum::response::{IntoResponse, Response};
use headquarter_contracts::{
    DetailsResponse, ErrorResponse, FirewallPolicyCoverageDto, FirewallPolicyCoverageReasonDto,
    FirewallPolicyDto, FirewallPolicyModeDto, FirewallPolicyRevisionsDto, FirewallPolicyRuleDto,
    FirewallPolicyRuntimeDto, FirewallPolicySnapshotDto, FirewallPolicyTargetDto,
    FirewallPolicyTargetKindDto, FirewallPolicyWorkloadDto,
};
use headquarter_core::{DomainError, Level};
use headquarter_middleware::{HttpError, Identity, PathParams, Session};
use headquarter_protocol::firewall_policy::{
    FirewallPolicyResult, PolicyCoverage, PolicyCoverageReason, PolicyMode, PolicyRuntime,
    PolicySnapshot, PolicyTarget, PolicyTargetKind,
};

use crate::config::AppState;
use crate::helpers::firewall_reads::DeviceStamp;
use crate::routes::devices::parse;

#[utoipa::path(
    post,
    path = "/api/v1/devices/{deviceId}/firewall/policy",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id")),
    responses(
        (status = OK, description = "One live policy snapshot or unavailability", body = DetailsResponse<FirewallPolicyDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "The caller is not the owner and administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse)
    )
)]
pub(super) async fn policy(
    State(state): State<AppState>,
    Identity(caller): Identity,
    session: Session,
    PathParams(device_id): PathParams<String>,
) -> Result<Response, HttpError> {
    let id = parse(&device_id)?;
    let authorize = async || {
        if !caller.reaches(Level::Administrator) || session.caller(&state.auth).await? != caller {
            return Err(DomainError::forbidden("Administrator access is required."));
        }
        let device = state.devices.get(&caller, id).await?;
        if !device.owned_by(&caller) {
            return Err(DomainError::forbidden(
                "Only the device owner may read its firewall policy.",
            ));
        }
        Ok(DeviceStamp::eligible(&device))
    };
    let status = if let Some(stamp) = authorize().await?
        && let Some(read) = state.polls.firewall.start_policy(id, stamp)
    {
        let delivery = read
            .response(async || matches!(authorize().await, Ok(Some(current)) if current == stamp))
            .await;
        if authorize().await? == Some(stamp) {
            delivery
                .and_then(|delivery| delivery.into_policy_result())
                .unwrap_or(FirewallPolicyResult::Unavailable)
        } else {
            FirewallPolicyResult::Unavailable
        }
    } else {
        FirewallPolicyResult::Unavailable
    };
    let data = match status {
        FirewallPolicyResult::Available(value) => FirewallPolicyDto::Available(snapshot(value)),
        FirewallPolicyResult::Changed => FirewallPolicyDto::Changed,
        FirewallPolicyResult::Stopped => FirewallPolicyDto::Stopped,
        FirewallPolicyResult::Denied => FirewallPolicyDto::Denied,
        FirewallPolicyResult::Incompatible => FirewallPolicyDto::Incompatible,
        FirewallPolicyResult::Oversized => FirewallPolicyDto::Oversized,
        FirewallPolicyResult::Unavailable => FirewallPolicyDto::Unavailable,
    };
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(DetailsResponse { data }),
    )
        .into_response())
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
        rules: value
            .rules
            .into_iter()
            .map(|row| FirewallPolicyRuleDto {
                target: target(row.target),
                saved_mode: row.saved_mode.map(mode),
                effective_mode: row.effective_mode.map(mode),
                coverage: coverage(row.coverage),
                pending: row.pending,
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
