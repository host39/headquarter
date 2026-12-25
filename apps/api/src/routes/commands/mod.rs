//! Changes sent to devices and the Activity log (ADR-010).
//!
//! | Route | Who |
//! | --- | --- |
//! | `POST /api/v1/commands` | Administrators |
//! | `GET /api/v1/commands/{commandId}`, `GET /api/v1/devices/{deviceId}/commands` | The device's owner and administrators |
//! | `POST /api/v1/commands/{commandId}/approve`, `.../decline` | The device's owner |
//! | `POST /api/v1/commands/{commandId}/cancel` | The device's owner and administrators |
//! | `GET /api/v1/activity` | Signed in: administrators see every entry, others their devices' entries |
//!
//! A new or approved command wakes the device's held poll, so it goes out at once.

mod serializer;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use headquarter_contracts::{
    ActivityDto, CommandDto, CreateCommandRequest, DetailsResponse, ErrorResponse, ListResponse,
};
use headquarter_core::{
    ActivityFilter, Command, DEFAULT_PAGE_SIZE, DomainError, Level, PaginationOptions,
    parse_rfc3339,
};
use headquarter_middleware::{
    HttpError, Identity, JsonBody, PathParams, QueryParams, RsAuth, guard,
};
use jiff::Timestamp;
use serde::Deserialize;
use utoipa::IntoParams;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::config::AppState;

/// The largest page a list returns.
const MAX_PAGE_SIZE: u32 = 100;

pub fn router(auth: &RsAuth) -> OpenApiRouter<AppState> {
    let signed_in = OpenApiRouter::new()
        .routes(routes!(get_command))
        .routes(routes!(approve_command))
        .routes(routes!(decline_command))
        .routes(routes!(cancel_command))
        .routes(routes!(list_device_commands))
        .routes(routes!(list_activity))
        .layer(guard(auth, Level::User));
    let administrators = OpenApiRouter::new()
        .routes(routes!(create_command))
        .layer(guard(auth, Level::Administrator));
    signed_in.merge(administrators)
}

type CommandResponse = Result<Json<DetailsResponse<CommandDto>>, HttpError>;

#[utoipa::path(
    post,
    path = "/api/v1/commands",
    tag = "commands",
    request_body = CreateCommandRequest,
    responses(
        (status = CREATED, description = "One command per device, in the order given: `queued`, `awaitingOwner` when the owner asked to approve each change, or `refused` with the reason when the device does not allow it", body = ListResponse<CommandDto>),
        (status = BAD_REQUEST, description = "Unknown capability, invalid arguments, or no devices", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "A device is not active or has too many changes waiting", body = ErrorResponse)
    )
)]
pub async fn create_command(
    State(state): State<AppState>,
    Identity(caller): Identity,
    JsonBody(request): JsonBody<CreateCommandRequest>,
) -> Result<(StatusCode, Json<ListResponse<CommandDto>>), HttpError> {
    let targets = request
        .device_ids
        .iter()
        .map(|id| {
            id.parse::<Uuid>().map_err(|_| {
                DomainError::validation(format!("{id} is not a valid id.")).with_field("deviceIds")
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let action = serializer::action(&request.capability, request.arguments)?;
    let commands = state.commands.send(&caller, &targets, action).await?;
    for command in &commands {
        state.polls.wake(command.device);
    }
    Ok((
        StatusCode::CREATED,
        Json(list(&state, commands.len() as u64, commands).await?),
    ))
}

#[utoipa::path(
    get,
    path = "/api/v1/commands/{commandId}",
    tag = "commands",
    params(("commandId" = String, Path, description = "Command id")),
    responses(
        (status = OK, description = "The command and where it is", body = DetailsResponse<CommandDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "A manager on someone else's device", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such command the caller may see", body = ErrorResponse)
    )
)]
pub async fn get_command(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(command_id): PathParams<String>,
) -> CommandResponse {
    let command = state
        .commands
        .get(&caller, parse(&command_id, "Command")?)
        .await?;
    respond(&state, command).await
}

#[utoipa::path(
    post,
    path = "/api/v1/commands/{commandId}/approve",
    tag = "commands",
    params(("commandId" = String, Path, description = "Command id")),
    responses(
        (status = OK, description = "Queued; refused when the device no longer allows it or its sender is no longer an administrator; or expired", body = DetailsResponse<CommandDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not the device's owner", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such command the caller may see", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "The command does not wait for the owner", body = ErrorResponse)
    )
)]
pub async fn approve_command(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(command_id): PathParams<String>,
) -> CommandResponse {
    let command = state
        .commands
        .approve(&caller, parse(&command_id, "Command")?)
        .await?;
    state.polls.wake(command.device);
    respond(&state, command).await
}

#[utoipa::path(
    post,
    path = "/api/v1/commands/{commandId}/decline",
    tag = "commands",
    params(("commandId" = String, Path, description = "Command id")),
    responses(
        (status = OK, description = "Cancelled with the reason `owner.declined`", body = DetailsResponse<CommandDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not the device's owner", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such command the caller may see", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "The command does not wait for the owner", body = ErrorResponse)
    )
)]
pub async fn decline_command(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(command_id): PathParams<String>,
) -> CommandResponse {
    let command = state
        .commands
        .decline(&caller, parse(&command_id, "Command")?)
        .await?;
    respond(&state, command).await
}

#[utoipa::path(
    post,
    path = "/api/v1/commands/{commandId}/cancel",
    tag = "commands",
    params(("commandId" = String, Path, description = "Command id")),
    responses(
        (status = OK, description = "Cancelled with the reason `withdrawn`", body = DetailsResponse<CommandDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Neither the device's owner nor an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such command the caller may see", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "The command was already sent or has ended", body = ErrorResponse)
    )
)]
pub async fn cancel_command(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(command_id): PathParams<String>,
) -> CommandResponse {
    let command = state
        .commands
        .cancel(&caller, parse(&command_id, "Command")?)
        .await?;
    respond(&state, command).await
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default, rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct PageQuery {
    /// Page size, 1 to 100 (default 25).
    limit: Option<u32>,
    offset: u32,
}

#[utoipa::path(
    get,
    path = "/api/v1/devices/{deviceId}/commands",
    tag = "commands",
    params(("deviceId" = String, Path, description = "Device id"), PageQuery),
    responses(
        (status = OK, description = "The device's commands, newest first", body = ListResponse<CommandDto>),
        (status = BAD_REQUEST, description = "Invalid query", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "A manager on someone else's device", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device the caller may see", body = ErrorResponse)
    )
)]
pub async fn list_device_commands(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(device_id): PathParams<String>,
    QueryParams(query): QueryParams<PageQuery>,
) -> Result<Json<ListResponse<CommandDto>>, HttpError> {
    let page = page(query.limit, query.offset)?;
    let result = state
        .commands
        .list(&caller, parse(&device_id, "Device")?, page)
        .await?;
    Ok(Json(list(&state, result.total, result.items).await?))
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default, rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct ActivityQuery {
    device_id: Option<String>,
    /// The account that acted.
    actor_id: Option<String>,
    /// Comma-separated action ids (`command.applied,command.failed`) or areas (`command`).
    action: Option<String>,
    /// Entries at or after this time (RFC 3339).
    from: Option<String>,
    /// Entries before this time (RFC 3339).
    to: Option<String>,
    /// Page size, 1 to 100 (default 25).
    limit: Option<u32>,
    offset: u32,
}

#[utoipa::path(
    get,
    path = "/api/v1/activity",
    tag = "commands",
    params(ActivityQuery),
    responses(
        (status = OK, description = "Audit entries, newest first: every entry for administrators, the entries of their own devices for everyone else", body = ListResponse<ActivityDto>),
        (status = BAD_REQUEST, description = "Invalid query", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse)
    )
)]
pub async fn list_activity(
    State(state): State<AppState>,
    Identity(caller): Identity,
    QueryParams(query): QueryParams<ActivityQuery>,
) -> Result<Json<ListResponse<ActivityDto>>, HttpError> {
    let filter = ActivityFilter {
        device: query
            .device_id
            .as_deref()
            .map(|id| uuid(id, "deviceId"))
            .transpose()?,
        actor: query
            .actor_id
            .as_deref()
            .map(|id| uuid(id, "actorId"))
            .transpose()?,
        actions: query
            .action
            .as_deref()
            .map(serializer::actions)
            .transpose()?
            .unwrap_or_default(),
        from: query
            .from
            .as_deref()
            .map(|at| time(at, "from"))
            .transpose()?,
        to: query.to.as_deref().map(|at| time(at, "to")).transpose()?,
    };
    let page = page(query.limit, query.offset)?;
    let result = state.devices.activity(&caller, filter, page).await?;
    let senders: Vec<Uuid> = result.items.iter().filter_map(serializer::sender).collect();
    let names = state.commands.usernames(&senders).await?;
    Ok(Json(ListResponse {
        total: result.total,
        items: result
            .items
            .into_iter()
            .map(|entry| serializer::activity(entry, &names))
            .collect(),
    }))
}

async fn respond(state: &AppState, command: Command) -> CommandResponse {
    let names = state.commands.usernames(&[command.requested_by]).await?;
    Ok(Json(DetailsResponse {
        data: serializer::command(command, &names),
    }))
}

async fn list(
    state: &AppState,
    total: u64,
    commands: Vec<Command>,
) -> Result<ListResponse<CommandDto>, HttpError> {
    let senders: Vec<Uuid> = commands
        .iter()
        .map(|command| command.requested_by)
        .collect();
    let names = state.commands.usernames(&senders).await?;
    Ok(ListResponse {
        total,
        items: commands
            .into_iter()
            .map(|command| serializer::command(command, &names))
            .collect(),
    })
}

pub(crate) fn page(limit: Option<u32>, offset: u32) -> Result<PaginationOptions, DomainError> {
    let limit = limit.unwrap_or(DEFAULT_PAGE_SIZE);
    if !(1..=MAX_PAGE_SIZE).contains(&limit) {
        return Err(DomainError::validation(format!(
            "`limit` must be between 1 and {MAX_PAGE_SIZE}."
        ))
        .with_field("limit"));
    }
    Ok(PaginationOptions { limit, offset })
}

/// An id from the path; anything else is a record that does not exist.
pub(crate) fn parse(id: &str, entity: &str) -> Result<Uuid, DomainError> {
    id.parse().map_err(|_| DomainError::not_found(entity, id))
}

/// An id from the query.
pub(crate) fn uuid(value: &str, field: &str) -> Result<Uuid, DomainError> {
    value.parse().map_err(|_| {
        DomainError::validation(format!("`{field}` is not a valid id.")).with_field(field)
    })
}

fn time(value: &str, field: &str) -> Result<Timestamp, DomainError> {
    parse_rfc3339(value).ok_or_else(|| {
        DomainError::validation(format!("`{field}` is not an RFC 3339 time.")).with_field(field)
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Method, Request};
    use headquarter_core::{Caller, Enroll, NewToken};
    use headquarter_protocol::{CapabilityId, DevicePolicy, KeyHash, Platform};
    use rsauth::Role;
    use serde_json::{Value, json};

    use super::*;
    use crate::helpers::testing::{
        Account, TestResponse, account, administrator, auth, config, send, services, with_services,
    };

    struct World {
        app: Router,
        admin: Account,
        manager: Account,
        user: Account,
        /// An active router owned by `user` whose agent allows host entries.
        device: Uuid,
    }

    async fn world() -> World {
        let auth = auth().await;
        let admin = administrator(&auth).await;
        let manager = account(&auth, &admin, "manager", Role::Manager).await;
        let user = account(&auth, &admin, "user", Role::User).await;
        let services = services();
        let caller = Caller::Account {
            id: admin.id,
            level: Level::Administrator,
        };
        let (token, _) = services
            .devices
            .create_token(
                &caller,
                NewToken {
                    name: Some("Router".to_owned()),
                    platform: Some(Platform::OpenWrt),
                    owner: Some(user.id),
                    ..NewToken::default()
                },
            )
            .await
            .expect("token");
        let device = services
            .devices
            .enroll(Enroll {
                message: headquarter_protocol::Enroll {
                    token: token.id,
                    secret: token.secret,
                    platform: Platform::OpenWrt,
                    hostname: "OpenWrt".to_owned(),
                    agent: "0.1.0".to_owned(),
                    supported: BTreeSet::from([CapabilityId::HostsEntries]),
                    policy: DevicePolicy {
                        capabilities: BTreeSet::from([CapabilityId::HostsEntries]),
                        ..DevicePolicy::default()
                    },
                    sent: 0,
                },
                key: KeyHash([1; 32]),
                address: None,
            })
            .await
            .expect("enrolled");
        services
            .devices
            .approve(&caller, device.id)
            .await
            .expect("approved");
        World {
            app: with_services(config(), auth, services),
            admin,
            manager,
            user,
            device: device.id,
        }
    }

    impl World {
        async fn call(
            &self,
            method: Method,
            path: &str,
            account: &Account,
            body: Option<Value>,
        ) -> TestResponse {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header(AUTHORIZATION, format!("Bearer {}", account.token));
            let body = match body {
                Some(body) => {
                    request = request.header(CONTENT_TYPE, "application/json");
                    Body::from(body.to_string())
                }
                None => Body::empty(),
            };
            send(self.app.clone(), request.body(body).expect("request")).await
        }

        async fn share(&self, body: Value) -> TestResponse {
            let path = format!("/api/v1/devices/{}/sharing", self.device);
            self.call(Method::PATCH, &path, &self.user, Some(body))
                .await
        }

        async fn send_host(&self, account: &Account) -> TestResponse {
            self.call(
                Method::POST,
                "/api/v1/commands",
                account,
                Some(json!({
                    "deviceIds": [self.device],
                    "capability": "hosts.entries",
                    "arguments": { "op": "put", "name": "nas", "address": "192.168.1.20" },
                })),
            )
            .await
        }
    }

    #[tokio::test]
    async fn the_owner_approves_a_change_and_sees_it_in_the_activity_log() {
        let world = world().await;
        let sharing = world
            .share(json!({ "capabilities": { "hosts.entries": true }, "askBeforeChange": true }))
            .await;
        assert_eq!(sharing.status, StatusCode::OK);
        assert_eq!(sharing.body["data"]["askBeforeChange"], true);
        let hosts = &sharing.body["data"]["capabilities"][2];
        assert_eq!(
            *hosts,
            json!({ "id": "hosts.entries", "supported": true, "allowedOnDevice": true, "on": true })
        );
        assert_eq!(sharing.body["data"]["capabilities"][1]["supported"], false);

        assert_eq!(
            world.send_host(&world.user).await.status,
            StatusCode::FORBIDDEN
        );
        let created = world.send_host(&world.admin).await;
        assert_eq!(created.status, StatusCode::CREATED);
        assert_eq!(created.body["total"], 1);
        let command = &created.body["items"][0];
        assert_eq!(command["state"], "awaitingOwner");
        assert_eq!(command["arguments"]["name"], "nas");
        assert_eq!(command["requestedBy"], world.admin.id.to_string());
        let id = command["id"].as_str().expect("id");

        let path = format!("/api/v1/commands/{id}");
        let manager = world.call(Method::GET, &path, &world.manager, None).await;
        assert_eq!(manager.status, StatusCode::FORBIDDEN);
        let refused = world
            .call(Method::POST, &format!("{path}/approve"), &world.admin, None)
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        let approved = world
            .call(Method::POST, &format!("{path}/approve"), &world.user, None)
            .await;
        assert_eq!(approved.status, StatusCode::OK);
        assert_eq!(approved.body["data"]["state"], "queued");
        assert_eq!(
            approved.body["data"]["approvedBy"],
            world.user.id.to_string()
        );
        let again = world
            .call(Method::POST, &format!("{path}/decline"), &world.user, None)
            .await;
        assert_eq!(again.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(again.body["code"], "COMMAND_STATE");

        let listed = world
            .call(
                Method::GET,
                &format!("/api/v1/devices/{}/commands", world.device),
                &world.user,
                None,
            )
            .await;
        assert_eq!(listed.body["total"], 1);
        assert_eq!(listed.body["items"][0]["id"], id);

        let activity = world
            .call(
                Method::GET,
                "/api/v1/activity?action=command",
                &world.user,
                None,
            )
            .await;
        assert_eq!(activity.status, StatusCode::OK);
        let actions: Vec<&str> = activity.body["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|entry| entry["action"].as_str().expect("action"))
            .collect();
        assert_eq!(actions, ["command.approved", "command.awaiting-owner"]);
        assert_eq!(activity.body["items"][0]["details"]["command"], id);
        // The manager owns no device, so their log is empty; administrators see everything.
        let manager = world
            .call(Method::GET, "/api/v1/activity", &world.manager, None)
            .await;
        assert_eq!(manager.body["total"], 0);
        let admin = world
            .call(
                Method::GET,
                &format!("/api/v1/activity?actorId={}", world.admin.id),
                &world.admin,
                None,
            )
            .await;
        assert!(admin.body["total"].as_u64().expect("total") >= 3);
        let invalid = world
            .call(
                Method::GET,
                "/api/v1/activity?action=calls",
                &world.admin,
                None,
            )
            .await;
        assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
        assert_eq!(invalid.body["field"], "action");
        let backwards = world
            .call(
                Method::GET,
                "/api/v1/activity?from=2026-12-20T00:00:00Z&to=2026-12-19T00:00:00Z",
                &world.admin,
                None,
            )
            .await;
        assert_eq!(backwards.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_owner_cancels_a_change_that_was_not_sent() {
        let world = world().await;
        world
            .share(json!({ "capabilities": { "hosts.entries": true } }))
            .await;
        let created = world.send_host(&world.admin).await;
        let id = created.body["items"][0]["id"].as_str().expect("id");
        let path = format!("/api/v1/commands/{id}/cancel");

        let manager = world.call(Method::POST, &path, &world.manager, None).await;
        assert_eq!(manager.status, StatusCode::FORBIDDEN);
        let cancelled = world.call(Method::POST, &path, &world.user, None).await;
        assert_eq!(cancelled.status, StatusCode::OK);
        assert_eq!(cancelled.body["data"]["state"], "cancelled");
        assert_eq!(cancelled.body["data"]["reason"], "withdrawn");
        let again = world.call(Method::POST, &path, &world.admin, None).await;
        assert_eq!(again.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn a_read_only_device_refuses_changes() {
        let world = world().await;
        assert_eq!(
            world
                .share(json!({ "capabilities": { "hosts.entries": true } }))
                .await
                .status,
            StatusCode::OK
        );
        let queued = world.send_host(&world.admin).await;
        assert_eq!(queued.body["items"][0]["state"], "queued");
        let locked = world
            .call(
                Method::PATCH,
                &format!("/api/v1/devices/{}", world.device),
                &world.admin,
                Some(json!({ "readOnly": true })),
            )
            .await;
        assert_eq!(locked.status, StatusCode::OK);
        assert_eq!(locked.body["data"]["readOnly"], true);
        // The waiting change lost its permission.
        let path = format!(
            "/api/v1/commands/{}",
            queued.body["items"][0]["id"].as_str().expect("id")
        );
        let cancelled = world.call(Method::GET, &path, &world.admin, None).await;
        assert_eq!(cancelled.body["data"]["state"], "cancelled");
        assert_eq!(cancelled.body["data"]["reason"], "permission.removed");

        let refused = world.send_host(&world.admin).await;
        assert_eq!(refused.status, StatusCode::CREATED);
        assert_eq!(refused.body["items"][0]["state"], "refused");
        assert_eq!(refused.body["items"][0]["reason"], "read_only");
        let sharing = world
            .share(json!({ "capabilities": { "hosts.entries": true } }))
            .await;
        assert_eq!(sharing.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(sharing.body["code"], "READ_ONLY");
    }

    #[tokio::test]
    async fn rejects_invalid_changes() {
        let world = world().await;
        for (body, field) in [
            (
                json!({ "deviceIds": [world.device], "capability": "calls.block", "arguments": {} }),
                "capability",
            ),
            (
                json!({ "deviceIds": [world.device], "capability": "hosts.entries", "arguments": { "op": "put" } }),
                "arguments",
            ),
            (
                json!({ "deviceIds": ["router"], "capability": "hosts.entries", "arguments": {} }),
                "deviceIds",
            ),
            (
                json!({ "deviceIds": [], "capability": "hosts.entries", "arguments": { "op": "remove", "name": "nas" } }),
                "deviceIds",
            ),
        ] {
            let response = world
                .call(Method::POST, "/api/v1/commands", &world.admin, Some(body))
                .await;
            assert_eq!(response.status, StatusCode::BAD_REQUEST, "{field}");
            assert_eq!(response.body["field"], field);
        }
        let missing = world
            .call(
                Method::POST,
                "/api/v1/commands",
                &world.admin,
                Some(json!({
                    "deviceIds": [Uuid::now_v7()],
                    "capability": "hosts.entries",
                    "arguments": { "op": "remove", "name": "nas" },
                })),
            )
            .await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND);
    }
}
