//! Device logs (#36, ADR-011).
//!
//! | Route | Who |
//! | --- | --- |
//! | `GET /api/v1/logs` | Signed in: administrators read every device, others the ones they own |
//! | `GET /api/v1/devices/{deviceId}/logs` | The owner and administrators |
//! | `GET /api/v1/devices/{deviceId}/log-storage` | The owner and administrators |
//! | `POST /api/v1/devices/{deviceId}/log-paths` | Administrators |
//! | `DELETE /api/v1/devices/{deviceId}/log-paths` | Administrators and the owner |
//! | `GET /api/v1/settings/logs` | Administrators |
//!
//! Every route sits behind the User level; the service checks ownership and the administrator
//! role. Lines come only from sources the owner shares now. A log path change wakes the device's
//! held poll so the agent fetches its new settings at once; the owner shares a path through
//! `PATCH /api/v1/devices/{deviceId}/sharing`.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use headquarter_contracts::{
    AddLogPathRequest, DetailsResponse, DeviceLogStorageDto, DeviceLogsDto, ErrorResponse,
    HubLogsDto, LogLevel, LogLineDto, LogStorageDto, LogVolumeDto, LogsStatus, SharingDto,
};
use headquarter_core::{
    DeviceLogs, DomainError, HubLogRequest, HubLogs, Level, LogRequest, LogStatus, StoredLine,
    parse_rfc3339, rfc3339,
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
use crate::routes::telemetry::serializer::{level, sharing, to_level};

pub fn router(auth: &RsAuth) -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_all_logs))
        .routes(routes!(get_logs))
        .routes(routes!(get_device_storage))
        .routes(routes!(add_log_path, remove_log_path))
        .layer(guard(auth, Level::User))
        .merge(
            OpenApiRouter::new()
                .routes(routes!(get_storage))
                .layer(guard(auth, Level::Administrator)),
        )
}

/// Bytes in a MiB.
const MIB: u64 = 1024 * 1024;

fn mib(bytes: u64) -> u32 {
    u32::try_from(bytes.div_ceil(MIB)).unwrap_or(u32::MAX)
}

#[utoipa::path(
    get,
    path = "/api/v1/settings/logs",
    tag = "logs",
    responses(
        (status = OK, description = "Default Log Retention, the total size cap and the storage logs use now (#46); the hub's operator sets the first two (`LOGS_RETENTION_DAYS`, `LOGS_MAX_MB`)", body = DetailsResponse<LogStorageDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse)
    )
)]
pub async fn get_storage(
    State(state): State<AppState>,
    Identity(caller): Identity,
) -> Result<Json<DetailsResponse<LogStorageDto>>, HttpError> {
    let used = state.logs.used(&caller).await?;
    let config = state.logs.config();
    Ok(Json(DetailsResponse {
        data: LogStorageDto {
            enabled: state.logs.enabled(),
            default_days: config.days,
            cap_mb: mib(config.cap),
            used_mb: used.map(mib),
        },
    }))
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default, rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct LogsQuery {
    /// RFC 3339; default 24 hours before `to`.
    from: Option<String>,
    /// RFC 3339, exclusive; default now.
    to: Option<String>,
    /// The lowest level shown; default every level.
    #[param(value_type = Option<LogLevel>)]
    minimum: Option<LogLevel>,
    /// One source: a log field id such as `logs.journal`, or a log path.
    source: Option<String>,
    /// Words or a phrase in the message, case ignored.
    search: Option<String>,
    /// 1 to 1000; default 200.
    limit: Option<u32>,
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default, rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct HubLogsQuery {
    /// RFC 3339; default 24 hours before `to`.
    from: Option<String>,
    /// RFC 3339, exclusive; default now.
    to: Option<String>,
    /// The lowest level shown; default every level.
    #[param(value_type = Option<LogLevel>)]
    minimum: Option<LogLevel>,
    /// Only this device's lines.
    device: Option<String>,
    /// Only the container lines of the app with this key in the apps file.
    app: Option<String>,
    /// Words or a phrase in the message, case ignored.
    search: Option<String>,
    /// 1 to 1000; default 200.
    limit: Option<u32>,
}

#[utoipa::path(
    get,
    path = "/api/v1/logs",
    tag = "logs",
    params(HubLogsQuery),
    responses(
        (status = OK, description = "The newest lines first of the devices the caller may read, from sources their owners share, with how many matched over time", body = DetailsResponse<HubLogsDto>),
        (status = BAD_REQUEST, description = "A bad time, range or limit", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "A manager on someone else's device", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device the caller may see", body = ErrorResponse)
    )
)]
pub async fn get_all_logs(
    State(state): State<AppState>,
    Identity(caller): Identity,
    QueryParams(query): QueryParams<HubLogsQuery>,
) -> Result<Json<DetailsResponse<HubLogsDto>>, HttpError> {
    let wanted = HubLogRequest {
        device: query.device.as_deref().map(parse).transpose()?,
        app: query.app,
        request: LogRequest {
            from: query
                .from
                .as_deref()
                .map(|from| time(from, "from"))
                .transpose()?,
            to: query.to.as_deref().map(|to| time(to, "to")).transpose()?,
            minimum: query.minimum.map(to_level),
            source: None,
            search: query.search,
            limit: query.limit,
        },
    };
    let logs = state.logs.all(&caller, wanted).await?;
    Ok(Json(DetailsResponse { data: all(logs) }))
}

#[utoipa::path(
    get,
    path = "/api/v1/devices/{deviceId}/logs",
    tag = "logs",
    params(("deviceId" = String, Path, description = "Device id"), LogsQuery),
    responses(
        (status = OK, description = "The newest lines first, from sources the owner shares; `status` explains an empty list (logs off on the hub, nothing shared)", body = DetailsResponse<DeviceLogsDto>),
        (status = BAD_REQUEST, description = "A bad time, range, source or limit", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "A manager on someone else's device", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device the caller may see", body = ErrorResponse)
    )
)]
pub async fn get_logs(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(device_id): PathParams<String>,
    QueryParams(query): QueryParams<LogsQuery>,
) -> Result<Json<DetailsResponse<DeviceLogsDto>>, HttpError> {
    let id = parse(&device_id)?;
    let request = LogRequest {
        from: query
            .from
            .as_deref()
            .map(|from| time(from, "from"))
            .transpose()?,
        to: query.to.as_deref().map(|to| time(to, "to")).transpose()?,
        minimum: query.minimum.map(to_level),
        source: query.source,
        search: query.search,
        limit: query.limit,
    };
    let logs = state.logs.read(&caller, id, request).await?;
    Ok(Json(DetailsResponse {
        data: lines(id, logs),
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/devices/{deviceId}/log-storage",
    tag = "logs",
    params(("deviceId" = String, Path, description = "Device id")),
    responses(
        (status = OK, description = "What the device's stored lines take on the hub", body = DetailsResponse<DeviceLogStorageDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "A manager on someone else's device", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device the caller may see", body = ErrorResponse)
    )
)]
pub async fn get_device_storage(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(device_id): PathParams<String>,
) -> Result<Json<DetailsResponse<DeviceLogStorageDto>>, HttpError> {
    let id = parse(&device_id)?;
    let used = state.logs.device_used(&caller, id).await?;
    Ok(Json(DetailsResponse {
        data: DeviceLogStorageDto {
            device_id: id.to_string(),
            used_mb: used.map(mib),
        },
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/devices/{deviceId}/log-paths",
    tag = "logs",
    params(("deviceId" = String, Path, description = "Device id")),
    request_body = AddLogPathRequest,
    responses(
        (status = CREATED, description = "The device's sharing with the new path: shared when the administrator owns the device, otherwise waiting for the owner", body = DetailsResponse<SharingDto>),
        (status = BAD_REQUEST, description = "Not an absolute path without `.` or `..`, or a phone", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "Too many paths, the device is archived, or it changed meanwhile", body = ErrorResponse)
    )
)]
pub async fn add_log_path(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(device_id): PathParams<String>,
    JsonBody(request): JsonBody<AddLogPathRequest>,
) -> Result<(StatusCode, Json<DetailsResponse<SharingDto>>), HttpError> {
    let id = parse(&device_id)?;
    state.logs.add_path(&caller, id, &request.pattern).await?;
    state.polls.wake(id);
    Ok((StatusCode::CREATED, Json(view(&state, &caller, id).await?)))
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default, rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct LogPathQuery {
    /// The path as it was added.
    pattern: String,
}

#[utoipa::path(
    delete,
    path = "/api/v1/devices/{deviceId}/log-paths",
    tag = "logs",
    params(("deviceId" = String, Path, description = "Device id"), LogPathQuery),
    responses(
        (status = OK, description = "The device's sharing without the path; its stored lines are being deleted", body = DetailsResponse<SharingDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Neither an administrator nor the owner", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device or path", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "The device is archived or changed meanwhile", body = ErrorResponse)
    )
)]
pub async fn remove_log_path(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(device_id): PathParams<String>,
    QueryParams(query): QueryParams<LogPathQuery>,
) -> Result<Json<DetailsResponse<SharingDto>>, HttpError> {
    let id = parse(&device_id)?;
    state.logs.remove_path(&caller, id, &query.pattern).await?;
    state.polls.wake(id);
    Ok(Json(view(&state, &caller, id).await?))
}

async fn view(
    state: &AppState,
    caller: &headquarter_core::Caller,
    id: Uuid,
) -> Result<DetailsResponse<SharingDto>, HttpError> {
    let view = state.telemetry.sharing(caller, id).await?;
    Ok(DetailsResponse {
        data: sharing(view, state.logs.enabled(), state.logs.config().days),
    })
}

fn all(logs: HubLogs) -> HubLogsDto {
    HubLogsDto {
        status: status(logs.status),
        lines: logs.lines.into_iter().map(line).collect(),
        total: logs
            .volume
            .values()
            .map(|counts| counts.debug + counts.info + counts.warning + counts.error)
            .sum(),
        step: logs.step,
        volume: logs
            .volume
            .into_iter()
            .map(|(time, counts)| LogVolumeDto {
                time: rfc3339(time),
                debug: counts.debug,
                info: counts.info,
                warning: counts.warning,
                error: counts.error,
            })
            .collect(),
    }
}

fn lines(id: Uuid, logs: DeviceLogs) -> DeviceLogsDto {
    DeviceLogsDto {
        device_id: id.to_string(),
        status: status(logs.status),
        lines: logs.lines.into_iter().map(line).collect(),
    }
}

pub fn status(status: LogStatus) -> LogsStatus {
    match status {
        LogStatus::Off => LogsStatus::Off,
        LogStatus::NotShared => LogsStatus::NotShared,
        LogStatus::SourceOff => LogsStatus::SourceOff,
        LogStatus::NotLinked => LogsStatus::NotLinked,
        LogStatus::Collecting => LogsStatus::Collecting,
    }
}

pub fn line(line: StoredLine) -> LogLineDto {
    LogLineDto {
        time: rfc3339(line.time),
        device_id: line.device.to_string(),
        level: level(line.level),
        source: line.source.id().to_owned(),
        name: line.name,
        path: line.path,
        message: line.message,
        extra: line.extra,
    }
}

pub fn time(value: &str, field: &str) -> Result<Timestamp, DomainError> {
    parse_rfc3339(value).ok_or_else(|| {
        DomainError::validation(format!("{field} must be an RFC 3339 time.")).with_field(field)
    })
}

/// A device id from the path; anything else is a device that does not exist.
fn parse(device_id: &str) -> Result<Uuid, DomainError> {
    device_id
        .parse()
        .map_err(|_| DomainError::not_found("Device", device_id))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Method, Request};
    use headquarter_core::{AppTags, Caller, Clock, DeviceRepository, Enroll, NewToken};
    use headquarter_protocol::{DevicePolicy, FieldId, KeyHash, Line, Logs, Platform, Source};
    use rsauth::Role;
    use serde_json::{Value, json};

    use super::*;
    use crate::helpers::testing::{
        Account, Services, TestResponse, account, administrator, auth, config, send, services,
        with_services,
    };

    struct World {
        app: Router,
        services: Services,
        admin: Account,
        manager: Account,
        user: Account,
        device: Uuid,
    }

    /// A Linux server owned by `user`, enrolled by the administrator; its agent allows the
    /// journal and files under `/var/log/app/`.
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
                    name: Some("NAS".to_owned()),
                    platform: Some(Platform::Linux),
                    owner: Some(user.id),
                    require_approval: Some(false),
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
                    platform: Platform::Linux,
                    hostname: "nas".to_owned(),
                    agent: "0.1.0".to_owned(),
                    supported: BTreeSet::new(),
                    policy: DevicePolicy {
                        fields: [FieldId::Cpu, FieldId::Journal].into(),
                        paths: ["/var/log/app/*.log".to_owned()].into(),
                        ..Default::default()
                    },
                    sent: 0,
                },
                key: KeyHash([1; 32]),
                address: None,
            })
            .await
            .expect("enrolled");
        World {
            app: with_services(config(), auth, services.clone()),
            services,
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
            account: Option<&Account>,
            body: Option<Value>,
        ) -> TestResponse {
            let mut request = Request::builder()
                .method(method)
                .uri(format!("/api/v1/devices/{}{path}", self.device));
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

        /// The agent sends one line per entry of `lines`: (source, path, message).
        async fn send_logs(&self, lines: &[(Source, Option<&str>, &str)]) {
            let device = self
                .services
                .repository
                .get(self.device)
                .await
                .expect("get")
                .expect("device");
            let now = u64::try_from(self.services.clock.now().as_millisecond()).expect("time");
            let lines = lines
                .iter()
                .map(|(source, path, message)| Line {
                    time: now - 1_000,
                    level: headquarter_protocol::Level::Info,
                    source: *source,
                    name: path.map_or("sshd", |_| "/var/log/app/web.log").to_owned(),
                    path: path.map(str::to_owned),
                    message: (*message).to_owned(),
                    extra: BTreeMap::new(),
                })
                .collect();
            self.services
                .logs
                .ingest(
                    &device,
                    Logs {
                        lines,
                        dropped: 0,
                        sent: now,
                    },
                    &AppTags::default(),
                )
                .await
                .expect("ingested");
        }
    }

    #[tokio::test]
    async fn shows_shared_lines_to_the_owner_and_administrators() {
        let world = world().await;
        let empty = world
            .call(Method::GET, "/logs", Some(&world.user), None)
            .await;
        assert_eq!(empty.status, StatusCode::OK, "{}", empty.body);
        assert_eq!(empty.body["data"]["status"], "notShared");

        let sharing = world
            .call(
                Method::PATCH,
                "/sharing",
                Some(&world.user),
                Some(json!({
                    "fields": { "logs.journal": { "shared": true, "minimum": "info", "keepDays": 7 } },
                })),
            )
            .await;
        assert_eq!(sharing.status, StatusCode::OK, "{}", sharing.body);
        assert_eq!(sharing.body["data"]["logsEnabled"], true);
        let journal = sharing.body["data"]["fields"]
            .as_array()
            .expect("fields")
            .iter()
            .find(|field| field["id"] == "logs.journal")
            .expect("journal")
            .clone();
        assert_eq!(journal["log"], json!({ "minimum": "info", "keepDays": 7 }));

        world
            .send_logs(&[(Source::Journal, None, "Accepted publickey")])
            .await;
        for account in [&world.user, &world.admin] {
            let read = world
                .call(Method::GET, "/logs?search=publickey", Some(account), None)
                .await;
            assert_eq!(read.status, StatusCode::OK, "{}", read.body);
            assert_eq!(read.body["data"]["status"], "collecting");
            assert_eq!(read.body["data"]["lines"][0]["source"], "journal");
            assert_eq!(
                read.body["data"]["lines"][0]["message"],
                "Accepted publickey"
            );
        }
        for (account, status) in [
            (Some(&world.user), StatusCode::OK),
            (Some(&world.admin), StatusCode::OK),
            (Some(&world.manager), StatusCode::FORBIDDEN),
            (None, StatusCode::UNAUTHORIZED),
        ] {
            let storage = world.call(Method::GET, "/log-storage", account, None).await;
            assert_eq!(storage.status, status, "{}", storage.body);
            if status == StatusCode::OK {
                assert_eq!(storage.body["data"]["usedMb"], 1, "rounded up");
            }
        }
        for (account, status, total) in [
            (&world.user, "collecting", 1),
            (&world.admin, "collecting", 1),
            (&world.manager, "notShared", 0),
        ] {
            let request = Request::builder()
                .uri("/api/v1/logs")
                .header(AUTHORIZATION, format!("Bearer {}", account.token))
                .body(Body::empty())
                .expect("request");
            let all = send(world.app.clone(), request).await;
            assert_eq!(all.status, StatusCode::OK, "{}", all.body);
            assert_eq!(all.body["data"]["status"], status);
            assert_eq!(all.body["data"]["total"], total);
            assert_eq!(all.body["data"]["step"], 1_800);
        }
        let manager = world
            .call(Method::GET, "/logs", Some(&world.manager), None)
            .await;
        assert_eq!(manager.status, StatusCode::FORBIDDEN);
        let guest = world.call(Method::GET, "/logs", None, None).await;
        assert_eq!(guest.status, StatusCode::UNAUTHORIZED);
        let bad = world
            .call(Method::GET, "/logs?from=yesterday", Some(&world.user), None)
            .await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST, "{}", bad.body);
        let unknown = world
            .call(Method::GET, "/logs?source=calls", Some(&world.user), None)
            .await;
        assert_eq!(unknown.status, StatusCode::BAD_REQUEST, "{}", unknown.body);
    }

    #[tokio::test]
    async fn administrators_add_log_paths_and_the_owner_shares_them() {
        let world = world().await;
        let path = json!({ "pattern": "/var/log/app/*.log" });
        let refused = world
            .call(
                Method::POST,
                "/log-paths",
                Some(&world.user),
                Some(path.clone()),
            )
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        let added = world
            .call(Method::POST, "/log-paths", Some(&world.admin), Some(path))
            .await;
        assert_eq!(added.status, StatusCode::CREATED, "{}", added.body);
        assert_eq!(
            added.body["data"]["logPaths"][0],
            json!({
                "pattern": "/var/log/app/*.log",
                "allowedOnDevice": true,
                "shared": false,
                "log": { "minimum": "info", "keepDays": 14 },
            })
        );

        let shared = world
            .call(
                Method::PATCH,
                "/sharing",
                Some(&world.user),
                Some(json!({ "logPaths": { "/var/log/app/*.log": { "shared": true } } })),
            )
            .await;
        assert_eq!(shared.status, StatusCode::OK, "{}", shared.body);
        assert_eq!(shared.body["data"]["logPaths"][0]["shared"], true);
        world
            .send_logs(&[(Source::File, Some("/var/log/app/*.log"), "GET /")])
            .await;
        let read = world
            .call(
                Method::GET,
                "/logs?source=%2Fvar%2Flog%2Fapp%2F*.log",
                Some(&world.user),
                None,
            )
            .await;
        assert_eq!(read.body["data"]["lines"][0]["path"], "/var/log/app/*.log");

        let removed = world
            .call(
                Method::DELETE,
                "/log-paths?pattern=%2Fvar%2Flog%2Fapp%2F*.log",
                Some(&world.user),
                None,
            )
            .await;
        assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
        assert_eq!(removed.body["data"]["logPaths"], json!([]));
        assert_eq!(world.services.logs.delete_pending().await.expect("run"), 1);
        world.services.log_store.finish();
        assert!(world.services.log_store.lines().is_empty());
        let missing = world
            .call(
                Method::DELETE,
                "/log-paths?pattern=%2Fvar%2Flog%2Fapp%2F*.log",
                Some(&world.user),
                None,
            )
            .await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND);
    }
}
