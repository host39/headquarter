//! Enrollment tokens and device administration (ADR-009, ADR-010).
//!
//! | Route | Level |
//! | --- | --- |
//! | `GET /api/v1/devices`, `GET /api/v1/devices/{deviceId}` | User (own devices; managers and administrators see all) |
//! | `/api/v1/devices/{deviceId}/firewall/grants` and grant items | Interactive device owner |
//! | Everything else | Administrator |
//!
//! The agent's calls arrive on the device listener ([`crate::routes::agent`]), never here. A
//! change an agent must learn about wakes its held poll.

mod firewall;
mod firewall_grants;
mod serializer;

use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL};
use axum::http::{HeaderMap, StatusCode};
use headquarter_contracts::{
    CreateEnrollmentTokenRequest, CreatedEnrollmentTokenDto, DetailsResponse, DeviceDto,
    DevicePalladiumDto, EnrollmentTokenDto, ErrorResponse, FirewallStatusDetailsDto,
    FirewallStatusDto, ListResponse, UpdateDeviceRequest,
};
use headquarter_core::{
    Caller, DEFAULT_PAGE_SIZE, Device, DeviceState, DeviceUpdate, DomainError, FirewallReadKind,
    Level, NewToken, PaginationOptions,
};
use headquarter_middleware::{
    HttpError, Identity, JsonBody, PathParams, QueryParams, RsAuth, Session, guard,
};
use headquarter_protocol::{FirewallRead, FirewallStatusResult};
use serde::Deserialize;
use tokio::time::Instant;
use utoipa::IntoParams;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::config::{AppState, FirewallWorker};
use crate::helpers::firewall_management;
use crate::helpers::firewall_reads::{DeviceStamp, LiveDelivery, ReadUnavailable};
use crate::helpers::firewall_worker;
use crate::routes::devices::firewall::ReadRefresh;
use crate::routes::devices::serializer::{expiry, id, to_platform};

/// The largest page a list returns.
const MAX_PAGE_SIZE: u32 = 100;

pub fn router(auth: &RsAuth) -> OpenApiRouter<AppState> {
    let signed_in = OpenApiRouter::new()
        .routes(routes!(list_devices))
        .routes(routes!(get_device))
        .routes(routes!(firewall_grants::list_firewall_grants))
        .routes(routes!(
            firewall_grants::set_firewall_grant,
            firewall_grants::revoke_firewall_grant
        ))
        .layer(guard(auth, Level::User));
    let administrators = OpenApiRouter::new()
        .routes(routes!(create_token, list_tokens))
        .routes(routes!(cancel_token))
        .routes(routes!(update_device, delete_device))
        .routes(routes!(approve_device))
        .routes(routes!(reject_device))
        .routes(routes!(revoke_device))
        .routes(routes!(rotate_device_key))
        .layer(guard(auth, Level::Administrator));
    signed_in
        .merge(administrators)
        .merge(firewall_worker_routes(auth))
}

pub(crate) fn firewall_worker_routes(auth: &RsAuth) -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(firewall_status))
        .routes(routes!(firewall::policy))
        .routes(routes!(firewall::preview))
        .routes(routes!(firewall::activity))
        .layer(guard(auth, Level::Administrator))
}

type DeviceResponse = Result<Json<DetailsResponse<DeviceDto>>, HttpError>;
type LiveDeviceResponse = Result<
    (
        [(axum::http::HeaderName, &'static str); 1],
        Json<DetailsResponse<DeviceDto>>,
    ),
    HttpError,
>;

#[utoipa::path(
    post,
    path = "/api/v1/enrollment-tokens",
    tag = "devices",
    request_body = CreateEnrollmentTokenRequest,
    responses(
        (status = CREATED, description = "The token, shown once", body = DetailsResponse<CreatedEnrollmentTokenDto>),
        (status = BAD_REQUEST, description = "Invalid input", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No device to replace", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "The device to replace is not active", body = ErrorResponse)
    )
)]
pub async fn create_token(
    State(state): State<AppState>,
    Identity(caller): Identity,
    JsonBody(request): JsonBody<CreateEnrollmentTokenRequest>,
) -> Result<(StatusCode, Json<DetailsResponse<CreatedEnrollmentTokenDto>>), HttpError> {
    let input = NewToken {
        name: request.name,
        platform: request.platform.map(to_platform),
        owner: id(request.owner_id, "ownerId")?,
        expiry: request.expiry.map(expiry).unwrap_or_default(),
        read_only: request.read_only,
        require_approval: request.require_approval,
        replaces: id(request.replaces, "replaces")?,
    };
    let (token, record) = state.devices.create_token(&caller, input).await?;
    let data = CreatedEnrollmentTokenDto {
        token: token.to_string(),
        enrollment: serializer::token(record),
    };
    Ok((StatusCode::CREATED, Json(DetailsResponse { data })))
}

#[utoipa::path(
    get,
    path = "/api/v1/enrollment-tokens",
    tag = "devices",
    responses(
        (status = OK, description = "Unused tokens that have not expired, newest first", body = ListResponse<EnrollmentTokenDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse)
    )
)]
pub async fn list_tokens(
    State(state): State<AppState>,
    Identity(caller): Identity,
) -> Result<Json<ListResponse<EnrollmentTokenDto>>, HttpError> {
    let tokens = state.devices.tokens(&caller).await?;
    Ok(Json(ListResponse {
        total: tokens.len() as u64,
        items: tokens.into_iter().map(serializer::token).collect(),
    }))
}

#[utoipa::path(
    delete,
    path = "/api/v1/enrollment-tokens/{tokenId}",
    tag = "devices",
    params(("tokenId" = String, Path, description = "The token id, the second part of the token")),
    responses(
        (status = NO_CONTENT, description = "The token can no longer enroll a device"),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such token", body = ErrorResponse)
    )
)]
pub async fn cancel_token(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(token_id): PathParams<String>,
) -> Result<StatusCode, HttpError> {
    state.devices.cancel_token(&caller, &token_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default, rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct DeviceListQuery {
    /// Rejected and revoked devices instead of pending and active ones.
    archived: bool,
    /// Page size, 1 to 100 (default 25).
    limit: Option<u32>,
    offset: u32,
}

#[utoipa::path(
    get,
    path = "/api/v1/devices",
    tag = "devices",
    params(DeviceListQuery),
    responses(
        (status = OK, description = "Devices the caller may see, newest first", body = ListResponse<DeviceDto>),
        (status = BAD_REQUEST, description = "Invalid query", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse)
    )
)]
pub async fn list_devices(
    State(state): State<AppState>,
    Identity(caller): Identity,
    QueryParams(query): QueryParams<DeviceListQuery>,
) -> Result<Json<ListResponse<DeviceDto>>, HttpError> {
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_SIZE);
    if !(1..=MAX_PAGE_SIZE).contains(&limit) {
        return Err(DomainError::validation(format!(
            "`limit` must be between 1 and {MAX_PAGE_SIZE}."
        ))
        .with_field("limit")
        .into());
    }
    let page = PaginationOptions {
        limit,
        offset: query.offset,
    };
    let (result, latest) = tokio::try_join!(
        state.devices.list(&caller, query.archived, page),
        state.releases.latest()
    )?;
    Ok(Json(ListResponse {
        items: result
            .items
            .into_iter()
            .map(|device| {
                let online = state.telemetry.online(&device);
                serializer::device(device, &caller, online, latest.as_ref())
            })
            .collect(),
        total: result.total,
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/devices/{deviceId}",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id")),
    responses(
        (status = OK, description = "The device; `details` is null for managers on other people's devices", body = DetailsResponse<DeviceDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device the caller may see", body = ErrorResponse)
    )
)]
pub async fn get_device(
    State(state): State<AppState>,
    Identity(caller): Identity,
    session: Result<Session, HttpError>,
    PathParams(device_id): PathParams<String>,
) -> LiveDeviceResponse {
    let device = state.devices.get(&caller, parse(&device_id)?).await?;
    let palladium = match &session {
        Ok(session) => palladium_for(&state, &device, &caller, session).await,
        Err(_) => None,
    };
    let id = device.id;
    let owner = device.owner;
    let revision = device.revision;
    let eligible = DeviceStamp::eligible(&device).is_some();
    let Json(mut response) = respond(&state, device, &caller).await?;
    if response.data.online
        && eligible
        && palladium.as_ref().is_some_and(|access| access.policy)
        && let Ok(session) = session
        && firewall_management::authorize(&state.devices, &state.auth, &session, &caller, id)
            .await
            .is_ok_and(|binding| {
                binding.authority.device_revision == revision
                    && Some(binding.authority.owner) == owner
            })
    {
        response.data.firewall_preview = Some(true);
    }
    response.data.palladium = palladium;
    Ok(([(CACHE_CONTROL, "no-store")], Json(response)))
}

async fn palladium_for(
    state: &AppState,
    device: &Device,
    caller: &Caller,
    session: &Session,
) -> Option<DevicePalladiumDto> {
    let settings = &state.config.palladium;
    if !settings.enabled
        || device.platform != headquarter_protocol::Platform::Linux
        || device.state != DeviceState::Active
        || device.archived_at.is_some()
        || !caller.reaches(Level::Administrator)
    {
        return None;
    }
    let binding = session.binding(&state.auth).await.ok()?;
    if &binding.0 != caller {
        return None;
    }
    let (policy, activity) = tokio::join!(
        state
            .devices
            .authorize_firewall_read(caller, device.id, FirewallReadKind::Policy),
        state
            .devices
            .authorize_firewall_read(caller, device.id, FirewallReadKind::Activity),
    );
    let policy_destinations = policy
        .as_ref()
        .is_ok_and(|permission| permission.destinations);
    let (policy, activity) = (policy.is_ok(), activity.is_ok());
    if (!policy && !activity) || session.binding(&state.auth).await.ok()? != binding {
        return None;
    }
    Some(DevicePalladiumDto {
        browser_url: if policy {
            settings.browser_url(device.id).map(str::to_owned)
        } else {
            None
        },
        policy,
        policy_destinations,
        activity,
    })
}

#[utoipa::path(
    post,
    path = "/api/v1/devices/{deviceId}/firewall/status",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id"), ReadRefresh),
    responses(
        (status = OK, description = "One live firewall status result or unavailability", body = DetailsResponse<FirewallStatusDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse)
    )
)]
async fn firewall_status(
    State(state): State<AppState>,
    Identity(caller): Identity,
    session: Session,
    PathParams(device_id): PathParams<String>,
    QueryParams(query): QueryParams<ReadRefresh>,
    headers: HeaderMap,
) -> Result<
    (
        [(axum::http::HeaderName, &'static str); 1],
        Json<DetailsResponse<FirewallStatusDto>>,
    ),
    HttpError,
> {
    let deadline = Instant::now() + Duration::from_millis(FirewallRead::MAX_BUDGET_MS.into());
    let id = parse(&device_id)?;
    if !caller.reaches(Level::Administrator) {
        return Err(DomainError::forbidden("Administrator access is required.").into());
    }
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
        if !current {
            return Err(DomainError::forbidden("Administrator access is required."));
        }
        let device = state.devices.get(&caller, id).await?;
        Ok((
            DeviceStamp::eligible(&device),
            state.telemetry.online(&device),
        ))
    };
    let (stamp, online) = authorize().await?;
    let data = match (&state.config.firewall_worker, stamp) {
        (_, None) => FirewallStatusDto::Unavailable,
        (FirewallWorker::Forwarder(socket), Some(stamp)) => {
            let result = if let Some(authorization) = headers.get(AUTHORIZATION).cloned() {
                firewall_worker::forward(socket, id, query.refresh, authorization, deadline).await
            } else {
                Ok(None)
            };
            // The owner rechecks this same bearer immediately before releasing live data.
            match result {
                Ok(Some(data)) if Instant::now() < deadline => data,
                Err(_) | Ok(Some(_)) if authorize().await?.0 == Some(stamp) => {
                    FirewallStatusDto::TimedOut
                }
                _ => FirewallStatusDto::Unavailable,
            }
        }
        (_, Some(stamp)) => {
            let session =
                binding.and_then(|(_, session)| caller.id().map(|account| (account, session)));
            match state
                .polls
                .firewall
                .start_status(id, stamp, session, query.refresh)
            {
                Ok(read) => {
                    let mut delivery = read
                        .response_with_deadline(async || matches!(authorize().await, Ok((Some(current), _)) if current == stamp))
                        .await;
                    if let Ok(Some(delivery)) = delivery.as_mut() {
                        delivery.verify_valkey().await;
                    }
                    if authorize().await?.0 == Some(stamp) {
                        match delivery.and_then(|delivery| {
                            LiveDelivery::finish_before_deadline(
                                delivery,
                                LiveDelivery::into_fresh_result,
                            )
                        }) {
                            Ok(result) => {
                                result.map_or(FirewallStatusDto::Unavailable, firewall_status_dto)
                            }
                            Err(_) => FirewallStatusDto::TimedOut,
                        }
                    } else {
                        FirewallStatusDto::Unavailable
                    }
                }
                Err(ReadUnavailable::UnsupportedAgent) => FirewallStatusDto::UnsupportedAgent,
                Err(ReadUnavailable::NoLocalPoll) if !online => FirewallStatusDto::Offline,
                Err(_) => FirewallStatusDto::Unavailable,
            }
        }
    };
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(DetailsResponse { data }),
    ))
}

fn firewall_status_dto(status: FirewallStatusResult) -> FirewallStatusDto {
    match status {
        FirewallStatusResult::Available(status) => {
            FirewallStatusDto::Available(FirewallStatusDetailsDto {
                on: status.on,
                enforcing: status.enforcing,
                status_revision: status.status_revision().to_owned(),
            })
        }
        FirewallStatusResult::Stopped => FirewallStatusDto::Stopped,
        FirewallStatusResult::Denied => FirewallStatusDto::Denied,
        FirewallStatusResult::Incompatible => FirewallStatusDto::Incompatible,
        FirewallStatusResult::Unavailable | FirewallStatusResult::Unchanged => {
            FirewallStatusDto::Unavailable
        }
    }
}

#[utoipa::path(
    patch,
    path = "/api/v1/devices/{deviceId}",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id")),
    request_body = UpdateDeviceRequest,
    responses(
        (status = OK, description = "The renamed or reassigned device, or its new Read Only setting. Reassigning resets what it shares; Read Only cancels its waiting changes", body = DetailsResponse<DeviceDto>),
        (status = BAD_REQUEST, description = "Invalid name or owner", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "The device changed meanwhile", body = ErrorResponse)
    )
)]
pub async fn update_device(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(device_id): PathParams<String>,
    JsonBody(request): JsonBody<UpdateDeviceRequest>,
) -> DeviceResponse {
    let changes = DeviceUpdate {
        name: request.name,
        owner: id(request.owner_id, "ownerId")?,
        read_only: request.read_only,
    };
    let device = state
        .devices
        .update(&caller, parse(&device_id)?, changes)
        .await?;
    state.polls.wake_device_change(device.id);
    respond(&state, device, &caller).await
}

#[utoipa::path(
    delete,
    path = "/api/v1/devices/{deviceId}",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id")),
    responses(
        (status = NO_CONTENT, description = "Deleted with everything stored for it except its audit entries"),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "The device is not rejected or revoked", body = ErrorResponse)
    )
)]
pub async fn delete_device(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(device_id): PathParams<String>,
) -> Result<StatusCode, HttpError> {
    let id = parse(&device_id)?;
    state.devices.delete(&caller, id).await?;
    state.polls.wake_device_change(id);
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/api/v1/devices/{deviceId}/approve",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id")),
    responses(
        (status = OK, description = "Active. A replacement returns the device it replaced, now with the new key", body = DetailsResponse<DeviceDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "Not pending, or the replaced device is no longer active", body = ErrorResponse)
    )
)]
pub async fn approve_device(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(device_id): PathParams<String>,
) -> DeviceResponse {
    let device = state.devices.approve(&caller, parse(&device_id)?).await?;
    state.polls.wake_device_change(device.id);
    respond(&state, device, &caller).await
}

#[utoipa::path(
    post,
    path = "/api/v1/devices/{deviceId}/reject",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id")),
    responses(
        (status = OK, description = "Rejected; its key can never be used again", body = DetailsResponse<DeviceDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "Not pending", body = ErrorResponse)
    )
)]
pub async fn reject_device(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(device_id): PathParams<String>,
) -> DeviceResponse {
    let device = state.devices.reject(&caller, parse(&device_id)?).await?;
    state.polls.wake_device_change(device.id);
    respond(&state, device, &caller).await
}

#[utoipa::path(
    post,
    path = "/api/v1/devices/{deviceId}/revoke",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id")),
    responses(
        (status = OK, description = "Revoked; refused from its next request on", body = DetailsResponse<DeviceDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "Not active", body = ErrorResponse)
    )
)]
pub async fn revoke_device(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(device_id): PathParams<String>,
) -> DeviceResponse {
    let device = state.devices.revoke(&caller, parse(&device_id)?).await?;
    state.polls.wake_device_change(device.id);
    respond(&state, device, &caller).await
}

#[utoipa::path(
    post,
    path = "/api/v1/devices/{deviceId}/rotate-key",
    tag = "devices",
    params(("deviceId" = String, Path, description = "Device id")),
    responses(
        (status = OK, description = "The agent generates a new key on its next poll and switches to it", body = DetailsResponse<DeviceDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "Not active", body = ErrorResponse)
    )
)]
pub async fn rotate_device_key(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(device_id): PathParams<String>,
) -> DeviceResponse {
    let device = state
        .devices
        .rotate_key(&caller, parse(&device_id)?)
        .await?;
    state.polls.wake_device_change(device.id);
    respond(&state, device, &caller).await
}

/// A device id from the path; anything else is a device that does not exist.
fn parse(device_id: &str) -> Result<Uuid, DomainError> {
    device_id
        .parse()
        .map_err(|_| DomainError::not_found("Device", device_id))
}

async fn respond(state: &AppState, device: Device, caller: &Caller) -> DeviceResponse {
    let online = state.telemetry.online(&device);
    let latest = state.releases.latest().await?;
    Ok(Json(DetailsResponse {
        data: serializer::device(device, caller, online, latest.as_ref()),
    }))
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Method, Request, StatusCode};
    use headquarter_core::{Caller, DeviceService, Enroll, Level};
    use headquarter_protocol::{KeyHash, Platform, Token};
    use rsauth::Role;
    use rsauth::RsAuth;
    use serde_json::{Value, json};

    use crate::helpers::testing::{
        Account, PIN, TestResponse, account, administrator, auth, config, send, services,
        with_services,
    };

    struct World {
        app: Router,
        auth: RsAuth,
        devices: DeviceService,
        admin: Account,
        manager: Account,
        user: Account,
    }

    async fn world() -> World {
        let auth = auth().await;
        let admin = administrator(&auth).await;
        let manager = account(&auth, &admin, "manager", Role::Manager).await;
        let user = account(&auth, &admin, "user", Role::User).await;
        let services = services();
        World {
            app: with_services(config(), auth.clone(), services.clone()),
            auth,
            devices: services.devices,
            admin,
            manager,
            user,
        }
    }

    impl World {
        async fn call(
            &self,
            method: Method,
            path: &str,
            account: Option<&Account>,
            body: Option<Value>,
        ) -> TestResponse {
            let mut request = Request::builder().method(method).uri(path);
            if let Some(account) = account {
                request = request.header(AUTHORIZATION, format!("Bearer {}", account.token));
            }
            let body = match body {
                Some(body) => {
                    request = request.header(CONTENT_TYPE, "application/json");
                    Body::from(body.to_string())
                }
                None => Body::empty(),
            };
            send(self.app.clone(), request.body(body).expect("request")).await
        }

        /// Creates a token through the API and returns it.
        async fn token(&self, body: Value) -> Token {
            let response = self
                .call(
                    Method::POST,
                    "/api/v1/enrollment-tokens",
                    Some(&self.admin),
                    Some(body),
                )
                .await;
            assert_eq!(response.status, StatusCode::CREATED, "{}", response.body);
            response.body["data"]["token"]
                .as_str()
                .expect("token")
                .parse()
                .expect("valid token")
        }

        /// Enrolls a device the way the device listener does, and returns its id.
        async fn enroll(&self, owner: &Account, key: u8) -> String {
            self.enroll_platform(owner, key, Platform::OpenWrt).await
        }

        async fn enroll_platform(&self, owner: &Account, key: u8, platform: Platform) -> String {
            let token = self
                .token(json!({ "name": "Router", "platform": platform, "ownerId": owner.id }))
                .await;
            let device = self
                .devices
                .enroll(Enroll {
                    message: headquarter_protocol::Enroll {
                        token: token.id,
                        secret: token.secret,
                        platform,
                        hostname: "OpenWrt".to_owned(),
                        agent: "0.1.0".to_owned(),
                        supported: Default::default(),
                        policy: Default::default(),
                        sent: 0,
                    },
                    key: KeyHash([key; 32]),
                    address: Some("192.168.1.1".to_owned()),
                })
                .await
                .expect("enrolled");
            device.id.to_string()
        }
    }

    #[tokio::test]
    async fn palladium_links_are_scoped_to_the_current_device_and_policy_reader() {
        let world = world().await;
        let first = world
            .enroll_platform(&world.admin, 91, Platform::Linux)
            .await;
        let second = world
            .enroll_platform(&world.admin, 92, Platform::Linux)
            .await;
        let guest_admin = account(
            &world.auth,
            &world.admin,
            "other_admin",
            Role::Administrator,
        )
        .await;
        let first_path = format!("/api/v1/devices/{first}");
        let second_path = format!("/api/v1/devices/{second}");
        let first_url = "https://first.example/palladium/";
        let second_url = "https://second.example/firewall/";
        for path in [&first_path, &second_path] {
            let approved = world
                .call(
                    Method::POST,
                    &format!("{path}/approve"),
                    Some(&world.admin),
                    None,
                )
                .await;
            assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
        }
        let disabled = world
            .call(Method::GET, &first_path, Some(&world.admin), None)
            .await;
        assert_eq!(disabled.status, StatusCode::OK);
        assert!(disabled.body["data"].get("palladium").is_none());

        let mut settings = config();
        let urls = json!({ first.clone(): first_url, second.clone(): second_url }).to_string();
        settings.palladium = crate::config::PalladiumConfig::new(true, Some(&urls));
        let mut services = services();
        services.devices = world.devices.clone();
        let app = with_services(settings, world.auth.clone(), services);
        let world = World { app, ..world };

        for (path, url) in [(&first_path, first_url), (&second_path, second_url)] {
            let answer = world
                .call(Method::GET, path, Some(&world.admin), None)
                .await;
            assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
            assert_eq!(answer.headers["cache-control"], "no-store");
            assert_eq!(
                answer.body["data"]["palladium"],
                json!({ "browserUrl": url, "policy": true, "policyDestinations": true, "activity": true })
            );
        }
        let list = world
            .call(Method::GET, "/api/v1/devices", Some(&world.admin), None)
            .await;
        assert_eq!(list.status, StatusCode::OK);
        let items = list.body["items"].as_array().expect("device list");
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(|item| item.get("palladium").is_none()));

        for caller in [&world.manager, &guest_admin] {
            let answer = world
                .call(Method::GET, &first_path, Some(caller), None)
                .await;
            assert_eq!(answer.status, StatusCode::OK);
            assert!(answer.body["data"].get("palladium").is_none());
        }
        let grant = world
            .call(
                Method::PUT,
                &format!("{first_path}/firewall/grants/{}", guest_admin.id),
                Some(&world.admin),
                Some(json!({
                    "revision": "0",
                    "scope": { "policy": false, "activity": true, "destinations": false }
                })),
            )
            .await;
        assert_eq!(grant.status, StatusCode::OK, "{}", grant.body);
        let answer = world
            .call(Method::GET, &first_path, Some(&guest_admin), None)
            .await;
        assert_eq!(
            answer.body["data"]["palladium"],
            json!({ "browserUrl": null, "policy": false, "policyDestinations": false, "activity": true })
        );

        let revision = grant.body["data"].as_str().expect("grant revision");
        let grant = world
            .call(
                Method::PUT,
                &format!("{first_path}/firewall/grants/{}", guest_admin.id),
                Some(&world.admin),
                Some(json!({
                    "revision": revision,
                    "scope": { "policy": true, "activity": false, "destinations": false }
                })),
            )
            .await;
        assert_eq!(grant.status, StatusCode::OK, "{}", grant.body);
        let answer = world
            .call(Method::GET, &first_path, Some(&guest_admin), None)
            .await;
        assert_eq!(
            answer.body["data"]["palladium"],
            json!({ "browserUrl": first_url, "policy": true, "policyDestinations": false, "activity": false })
        );
    }

    /// Every route with the lowest level it allows.
    const ROUTES: [(&str, &str, Level); 13] = [
        ("GET", "/api/v1/devices", Level::User),
        ("GET", "/api/v1/devices/{id}", Level::User),
        ("POST", "/api/v1/enrollment-tokens", Level::Administrator),
        ("GET", "/api/v1/enrollment-tokens", Level::Administrator),
        (
            "DELETE",
            "/api/v1/enrollment-tokens/AAAAAAAAAAAA",
            Level::Administrator,
        ),
        ("PATCH", "/api/v1/devices/{id}", Level::Administrator),
        ("DELETE", "/api/v1/devices/{id}", Level::Administrator),
        ("POST", "/api/v1/devices/{id}/approve", Level::Administrator),
        ("POST", "/api/v1/devices/{id}/reject", Level::Administrator),
        ("POST", "/api/v1/devices/{id}/revoke", Level::Administrator),
        (
            "POST",
            "/api/v1/devices/{id}/rotate-key",
            Level::Administrator,
        ),
        ("GET", "/api/v1/hub-key", Level::Administrator),
        ("DELETE", "/api/v1/hub-key/rotation", Level::Administrator),
    ];

    #[tokio::test]
    async fn each_route_answers_by_access_level() {
        let world = world().await;
        let id = world.enroll(&world.user, 1).await;
        for (method, path, level) in ROUTES {
            let path = path.replace("{id}", &id);
            let method: Method = method.parse().expect("method");
            let body = matches!(method, Method::POST | Method::PATCH).then(|| json!({}));
            let guest = world.call(method.clone(), &path, None, body.clone()).await;
            assert_eq!(
                guest.status,
                StatusCode::UNAUTHORIZED,
                "guest {method} {path}"
            );
            for (caller, caller_level) in
                [(&world.user, Level::User), (&world.manager, Level::Manager)]
            {
                let response = world
                    .call(method.clone(), &path, Some(caller), body.clone())
                    .await;
                if caller_level < level {
                    assert_eq!(
                        response.status,
                        StatusCode::FORBIDDEN,
                        "{caller_level:?} {method} {path}"
                    );
                    assert_eq!(response.body["code"], "FORBIDDEN");
                } else {
                    assert_eq!(response.status, StatusCode::OK, "{caller_level:?} {path}");
                }
            }
        }
    }

    /// A request whose headers passed the guard and whose body comes only after the session or
    /// the role ended changes nothing.
    #[tokio::test]
    async fn a_request_held_open_loses_with_its_session_or_role() {
        let world = world().await;
        for (path, lose) in [
            ("/api/auth/logout", "session"),
            ("/api/admin/users/{id}", "role"),
        ] {
            let auth = world.auth.clone();
            let second = account(&auth, &world.admin, lose, Role::Administrator).await;
            let (release, held) = tokio::sync::oneshot::channel::<()>();
            let (started, reading) = tokio::sync::oneshot::channel::<()>();
            let body = Body::from_stream(futures_util::stream::once(async move {
                let _ = started.send(());
                let _ = held.await;
                Ok::<_, std::io::Error>(json!({ "name": "Late", "platform": "linux" }).to_string())
            }));
            let request = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/enrollment-tokens")
                .header(AUTHORIZATION, format!("Bearer {}", second.token))
                .header(CONTENT_TYPE, "application/json")
                .body(body)
                .expect("request");
            let open = tokio::spawn(send(world.app.clone(), request));
            // The guard let the headers through and now waits for the body.
            reading.await.expect("the body is read");
            let response = if lose == "session" {
                world.call(Method::POST, path, Some(&second), None).await
            } else {
                let path = path.replace("{id}", &second.id.to_string());
                let patch = Some(json!({ "role": "user" }));
                world
                    .call(Method::PATCH, &path, Some(&world.admin), patch)
                    .await
            };
            assert!(response.status.is_success(), "{lose}: {}", response.body);
            release.send(()).expect("released");
            let answer = open.await.expect("answered").status;
            // A role change ends the account's sessions too.
            assert_eq!(answer, StatusCode::UNAUTHORIZED, "{lose}");
        }
        let tokens = world
            .devices
            .tokens(&Caller::Account {
                id: world.admin.id,
                level: Level::Administrator,
            })
            .await;
        assert!(tokens.expect("tokens").is_empty());
    }

    #[tokio::test]
    async fn administrators_create_list_and_cancel_tokens() {
        let world = world().await;
        let response = world
            .call(
                Method::POST,
                "/api/v1/enrollment-tokens",
                Some(&world.admin),
                Some(json!({ "name": "NAS", "platform": "linux", "expiry": "7d" })),
            )
            .await;
        assert_eq!(response.status, StatusCode::CREATED);
        let data = &response.body["data"];
        let token: Token = data["token"]
            .as_str()
            .expect("token")
            .parse()
            .expect("token");
        assert_eq!(token.pin, PIN);
        let enrollment = &data["enrollment"];
        assert_eq!(enrollment["id"], token.id.to_string());
        assert_eq!(enrollment["ownerId"], world.admin.id.to_string());
        assert_eq!(enrollment["requireApproval"], true);
        assert_eq!(enrollment["readOnly"], false);
        assert_eq!(enrollment["expiresAt"], "2026-12-26T12:00:00+00:00");
        assert!(!response.body.to_string().contains("secretHash"));

        let list = world
            .call(
                Method::GET,
                "/api/v1/enrollment-tokens",
                Some(&world.admin),
                None,
            )
            .await;
        assert_eq!(list.body["total"], 1);
        assert_eq!(list.body["items"][0], *enrollment);
        // The list never repeats the secret.
        assert!(!list.body.to_string().contains(&token.secret.to_string()));

        let path = format!("/api/v1/enrollment-tokens/{}", token.id);
        let cancelled = world
            .call(Method::DELETE, &path, Some(&world.admin), None)
            .await;
        assert_eq!(cancelled.status, StatusCode::NO_CONTENT);
        let again = world
            .call(Method::DELETE, &path, Some(&world.admin), None)
            .await;
        assert_eq!(again.status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn rejects_invalid_token_requests() {
        let world = world().await;
        for (body, field) in [
            (json!({ "platform": "linux" }), "name"),
            (json!({ "name": "NAS" }), "platform"),
            (
                json!({ "name": "NAS", "platform": "linux", "ownerId": "me" }),
                "ownerId",
            ),
        ] {
            let response = world
                .call(
                    Method::POST,
                    "/api/v1/enrollment-tokens",
                    Some(&world.admin),
                    Some(body),
                )
                .await;
            assert_eq!(response.status, StatusCode::BAD_REQUEST);
            assert_eq!(response.body["field"], field);
        }
        let unknown = world
            .call(
                Method::POST,
                "/api/v1/enrollment-tokens",
                Some(&world.admin),
                Some(json!({ "name": "NAS", "platform": "plan9" })),
            )
            .await;
        assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
        assert_eq!(unknown.body["code"], "VALIDATION_ERROR");
    }

    #[tokio::test]
    async fn administers_a_device_from_pending_to_deleted() {
        let world = world().await;
        let id = world.enroll(&world.user, 1).await;
        let device = format!("/api/v1/devices/{id}");
        let admin = Some(&world.admin);

        let pending = world
            .call(Method::GET, "/api/v1/devices", admin, None)
            .await;
        assert_eq!(pending.body["total"], 1);
        let item = &pending.body["items"][0];
        assert_eq!(item["state"], "pending");
        assert_eq!(item["platform"], "openwrt");
        assert_eq!(item["ownerId"], world.user.id.to_string());
        assert_eq!(
            item["details"]["fingerprint"],
            KeyHash([1; 32]).fingerprint()
        );
        assert_eq!(item["details"]["address"], "192.168.1.1");

        let approved = world
            .call(Method::POST, &format!("{device}/approve"), admin, None)
            .await;
        assert_eq!(approved.status, StatusCode::OK);
        assert_eq!(approved.body["data"]["state"], "active");
        let again = world
            .call(Method::POST, &format!("{device}/approve"), admin, None)
            .await;
        assert_eq!(again.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(again.body["code"], "DEVICE_STATE");

        let renamed = world
            .call(
                Method::PATCH,
                &device,
                admin,
                Some(json!({ "name": "Office router", "ownerId": world.manager.id })),
            )
            .await;
        assert_eq!(renamed.status, StatusCode::OK);
        assert_eq!(renamed.body["data"]["name"], "Office router");
        assert_eq!(
            renamed.body["data"]["ownerId"],
            world.manager.id.to_string()
        );

        let refused = world.call(Method::DELETE, &device, admin, None).await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        let revoked = world
            .call(Method::POST, &format!("{device}/revoke"), admin, None)
            .await;
        assert_eq!(revoked.body["data"]["state"], "revoked");
        assert!(revoked.body["data"]["archivedAt"].is_string());
        let current = world
            .call(Method::GET, "/api/v1/devices", admin, None)
            .await;
        assert_eq!(current.body["total"], 0);
        let archived = world
            .call(Method::GET, "/api/v1/devices?archived=true", admin, None)
            .await;
        assert_eq!(archived.body["items"][0]["id"], id);

        let deleted = world.call(Method::DELETE, &device, admin, None).await;
        assert_eq!(deleted.status, StatusCode::NO_CONTENT);
        let gone = world.call(Method::GET, &device, admin, None).await;
        assert_eq!(gone.status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn owners_see_their_devices_and_managers_see_no_details() {
        let world = world().await;
        let own = world.enroll(&world.user, 1).await;
        let other = world.enroll(&world.admin, 2).await;

        let mine = world
            .call(Method::GET, "/api/v1/devices", Some(&world.user), None)
            .await;
        assert_eq!(mine.body["total"], 1);
        assert_eq!(mine.body["items"][0]["id"], own);
        assert!(mine.body["items"][0]["details"].is_object());
        let hidden = world
            .call(
                Method::GET,
                &format!("/api/v1/devices/{other}"),
                Some(&world.user),
                None,
            )
            .await;
        assert_eq!(hidden.status, StatusCode::NOT_FOUND);

        let all = world
            .call(Method::GET, "/api/v1/devices", Some(&world.manager), None)
            .await;
        assert_eq!(all.body["total"], 2);
        for item in all.body["items"].as_array().expect("items") {
            assert_eq!(item["details"], Value::Null);
            assert!(item["ownerId"].is_string() && item["lastSeenAt"].is_string());
        }
    }

    #[tokio::test]
    async fn validates_paths_and_queries() {
        let world = world().await;
        let admin = Some(&world.admin);
        for query in ["limit=0", "limit=101", "archived=maybe"] {
            let response = world
                .call(
                    Method::GET,
                    &format!("/api/v1/devices?{query}"),
                    admin,
                    None,
                )
                .await;
            assert_eq!(response.status, StatusCode::BAD_REQUEST, "{query}");
            assert_eq!(response.body["code"], "VALIDATION_ERROR");
        }
        let page = world
            .call(
                Method::GET,
                "/api/v1/devices?limit=100&offset=5",
                admin,
                None,
            )
            .await;
        assert_eq!(page.status, StatusCode::OK);
        let missing = world
            .call(Method::GET, "/api/v1/devices/not-an-id", admin, None)
            .await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND);
        assert_eq!(missing.body["code"], "ENTITY_NOT_FOUND");
    }

    #[tokio::test]
    async fn documents_the_routes() {
        let response =
            crate::helpers::testing::get(crate::helpers::testing::app().await, "/doc").await;
        let paths = &response.body["paths"];
        for path in [
            "/api/v1/enrollment-tokens",
            "/api/v1/enrollment-tokens/{tokenId}",
            "/api/v1/devices",
            "/api/v1/devices/{deviceId}",
            "/api/v1/devices/{deviceId}/approve",
            "/api/v1/devices/{deviceId}/reject",
            "/api/v1/devices/{deviceId}/revoke",
        ] {
            assert!(paths[path].is_object(), "{path}");
        }
        assert!(paths["/api/v1/devices/{deviceId}"]["patch"].is_object());
    }
}
