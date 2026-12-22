//! Device telemetry and what each device shares (ADR-008, ADR-010, ADR-011).
//!
//! | Route | Who |
//! | --- | --- |
//! | `GET /api/v1/devices/{deviceId}/telemetry` | The owner and administrators |
//! | `GET /api/v1/devices/{deviceId}/telemetry/{fieldId}` | The owner and administrators |
//! | `GET /api/v1/devices/{deviceId}/sharing` | The owner and administrators |
//! | `PATCH /api/v1/devices/{deviceId}/sharing` | The owner only |
//!
//! Every route sits behind the User level; the service checks ownership. Managers get 403 on
//! other people's devices, and users 404. A sharing change wakes the device's held poll so the
//! agent fetches its new settings at once.

pub(crate) mod serializer;

use axum::Json;
use axum::extract::State;
use headquarter_contracts::{
    DetailsResponse, ErrorResponse, HistoryRange, SharingDto, TelemetryDto, TelemetryHistoryDto,
    UpdateSharingRequest,
};
use headquarter_core::{DomainError, Level};
use headquarter_middleware::{
    HttpError, Identity, JsonBody, PathParams, QueryParams, RsAuth, guard,
};
use headquarter_protocol::FieldId;
use serde::Deserialize;
use utoipa::IntoParams;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::config::AppState;

pub fn router(auth: &RsAuth) -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_telemetry))
        .routes(routes!(get_field_history))
        .routes(routes!(get_sharing, update_sharing))
        .layer(guard(auth, Level::User))
}

#[utoipa::path(
    get,
    path = "/api/v1/devices/{deviceId}/telemetry",
    tag = "telemetry",
    params(("deviceId" = String, Path, description = "Device id")),
    responses(
        (status = OK, description = "Every catalog field: its status, the latest value while shared, and whether it is stale", body = DetailsResponse<TelemetryDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "A manager on someone else's device", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device the caller may see", body = ErrorResponse)
    )
)]
pub async fn get_telemetry(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(device_id): PathParams<String>,
) -> Result<Json<DetailsResponse<TelemetryDto>>, HttpError> {
    let overview = state
        .telemetry
        .overview(&caller, parse(&device_id)?)
        .await?;
    Ok(Json(DetailsResponse {
        data: serializer::overview(overview),
    }))
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default, rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct HistoryQuery {
    /// `24h` (raw samples, the default), `7d` (hourly), `30d` or `90d` (6 hour buckets).
    #[param(value_type = Option<HistoryRange>)]
    range: HistoryRange,
}

#[utoipa::path(
    get,
    path = "/api/v1/devices/{deviceId}/telemetry/{fieldId}",
    tag = "telemetry",
    params(
        ("deviceId" = String, Path, description = "Device id"),
        ("fieldId" = String, Path, description = "A numeric field that keeps history, such as `health.cpu`"),
        HistoryQuery
    ),
    responses(
        (status = OK, description = "One series per instance (mount, sensor), oldest point first", body = DetailsResponse<TelemetryHistoryDto>),
        (status = BAD_REQUEST, description = "Invalid range", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "A manager on someone else's device", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device or field", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "The field is not shared, keeps no history, or keeps less than the range", body = ErrorResponse)
    )
)]
pub async fn get_field_history(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams((device_id, field_id)): PathParams<(String, String)>,
    QueryParams(query): QueryParams<HistoryQuery>,
) -> Result<Json<DetailsResponse<TelemetryHistoryDto>>, HttpError> {
    let series = state
        .telemetry
        .history(
            &caller,
            parse(&device_id)?,
            &field_id,
            serializer::range(query.range),
        )
        .await?;
    let field =
        FieldId::parse(&field_id).ok_or_else(|| DomainError::not_found("Field", &field_id))?;
    Ok(Json(DetailsResponse {
        data: serializer::chart(field, query.range, series),
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/devices/{deviceId}/sharing",
    tag = "telemetry",
    params(("deviceId" = String, Path, description = "Device id")),
    responses(
        (status = OK, description = "What the device shares, how long each field keeps history, and the report interval", body = DetailsResponse<SharingDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "A manager on someone else's device", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device the caller may see", body = ErrorResponse)
    )
)]
pub async fn get_sharing(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(device_id): PathParams<String>,
) -> Result<Json<DetailsResponse<SharingDto>>, HttpError> {
    let sharing = state.telemetry.sharing(&caller, parse(&device_id)?).await?;
    Ok(Json(DetailsResponse {
        data: serializer::sharing(sharing, state.logs.enabled(), state.logs.config().days),
    }))
}

#[utoipa::path(
    patch,
    path = "/api/v1/devices/{deviceId}/sharing",
    tag = "telemetry",
    params(("deviceId" = String, Path, description = "Device id")),
    request_body = UpdateSharingRequest,
    responses(
        (status = OK, description = "The new sharing. Turning a field off deletes what the hub stored of it; `latest` deletes its history", body = DetailsResponse<SharingDto>),
        (status = BAD_REQUEST, description = "Unknown field, a field this platform lacks, history for a field that keeps none, or an interval out of range", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not the device's owner", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such device the caller may see", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "The field is off on the device, the device is archived, or it changed meanwhile", body = ErrorResponse)
    )
)]
pub async fn update_sharing(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(device_id): PathParams<String>,
    JsonBody(request): JsonBody<UpdateSharingRequest>,
) -> Result<Json<DetailsResponse<SharingDto>>, HttpError> {
    let id = parse(&device_id)?;
    let sharing = state
        .telemetry
        .share(&caller, id, serializer::update(request))
        .await?;
    state.polls.wake(id);
    Ok(Json(DetailsResponse {
        data: serializer::sharing(sharing, state.logs.enabled(), state.logs.config().days),
    }))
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
    use axum::http::{Method, Request, StatusCode};
    use headquarter_core::{Caller, Clock, Enroll, NewToken};
    use headquarter_protocol::{DevicePolicy, KeyHash, Platform, Sample, Value as Reported};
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
                        read_only: false,
                        unavailable: Default::default(),
                        fields: [FieldId::Cpu, FieldId::Disk, FieldId::Containers].into(),
                        capabilities: BTreeSet::new(),
                        ..Default::default()
                    },
                    sent: 0,
                },
                key: KeyHash([1; 32]),
                address: None,
            })
            .await
            .expect("enrolled");
        let now = u64::try_from(services.clock.now().as_millisecond()).expect("positive");
        services
            .telemetry
            .ingest(
                device.clone(),
                vec![Sample {
                    time: now - 60_000,
                    values: BTreeMap::from([
                        (FieldId::Cpu, Reported::Number(12.5)),
                        (
                            FieldId::Disk,
                            Reported::Gauges(BTreeMap::from([("/".to_owned(), 40.0)])),
                        ),
                    ]),
                }],
                now,
            )
            .await
            .expect("stored");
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
    }

    fn field<'a>(body: &'a Value, id: &str) -> &'a Value {
        body["data"]["fields"]
            .as_array()
            .expect("fields")
            .iter()
            .find(|field| field["id"] == id)
            .expect("listed")
    }

    #[tokio::test]
    async fn shows_telemetry_to_the_owner_and_administrators() {
        let world = world().await;
        let owner = world
            .call(Method::GET, "/telemetry", Some(&world.user), None)
            .await;
        assert_eq!(owner.status, StatusCode::OK, "{}", owner.body);
        assert_eq!(owner.body["data"]["online"], true);
        assert_eq!(owner.body["data"]["interval"], 900);
        let cpu = field(&owner.body, "health.cpu");
        assert_eq!(
            (cpu["status"].clone(), cpu["value"].clone()),
            (json!("shared"), json!(12.5))
        );
        assert_eq!(cpu["history"], "30d");
        assert_eq!(
            field(&owner.body, "health.disk")["value"],
            json!({ "/": 40.0 })
        );
        assert_eq!(field(&owner.body, "health.memory")["status"], "deviceOff");
        assert_eq!(field(&owner.body, "router.hosts")["status"], "notSupported");

        let admin = world
            .call(Method::GET, "/telemetry", Some(&world.admin), None)
            .await;
        let containers = field(&admin.body, "containers.list");
        assert_eq!(containers["status"], "ownerOff");
        assert_eq!(containers["value"], Value::Null);

        let manager = world
            .call(Method::GET, "/telemetry", Some(&world.manager), None)
            .await;
        assert_eq!(manager.status, StatusCode::FORBIDDEN);
        let guest = world.call(Method::GET, "/telemetry", None, None).await;
        assert_eq!(guest.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn charts_a_field() {
        let world = world().await;
        let chart = world
            .call(
                Method::GET,
                "/telemetry/health.disk",
                Some(&world.user),
                None,
            )
            .await;
        assert_eq!(chart.status, StatusCode::OK, "{}", chart.body);
        assert_eq!(chart.body["data"]["range"], "24h");
        assert_eq!(chart.body["data"]["series"][0]["instance"], "/");
        assert_eq!(
            chart.body["data"]["series"][0]["points"][0]["average"],
            40.0
        );
        let cpu = world
            .call(
                Method::GET,
                "/telemetry/health.cpu?range=7d",
                Some(&world.admin),
                None,
            )
            .await;
        assert_eq!(cpu.status, StatusCode::OK);
        assert_eq!(cpu.body["data"]["series"][0]["instance"], Value::Null);
        let long = world
            .call(
                Method::GET,
                "/telemetry/health.cpu?range=90d",
                Some(&world.user),
                None,
            )
            .await;
        assert_eq!(long.status, StatusCode::UNPROCESSABLE_ENTITY);
        let invalid = world
            .call(
                Method::GET,
                "/telemetry/health.cpu?range=1y",
                Some(&world.user),
                None,
            )
            .await;
        assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
        let unknown = world
            .call(Method::GET, "/telemetry/calls.log", Some(&world.user), None)
            .await;
        assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn only_the_owner_changes_sharing() {
        let world = world().await;
        let viewed = world
            .call(Method::GET, "/sharing", Some(&world.admin), None)
            .await;
        assert_eq!(viewed.status, StatusCode::OK);
        assert_eq!(viewed.body["data"]["editable"], false);
        assert_eq!(
            field(&viewed.body, "health.memory")["allowedOnDevice"],
            false
        );
        assert_eq!(field(&viewed.body, "containers.list")["class"], "personal");

        let change = json!({
            "interval": 3600,
            "fields": {
                "health.cpu": { "shared": false },
                "containers.list": { "shared": true },
                "health.disk": { "history": "90d" },
            },
        });
        let refused = world
            .call(
                Method::PATCH,
                "/sharing",
                Some(&world.admin),
                Some(change.clone()),
            )
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        let changed = world
            .call(Method::PATCH, "/sharing", Some(&world.user), Some(change))
            .await;
        assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
        assert_eq!(changed.body["data"]["interval"], 3600);
        assert_eq!(field(&changed.body, "health.cpu")["shared"], false);
        assert_eq!(field(&changed.body, "health.disk")["history"], "90d");
        // What was stored of the field is gone.
        let readings = world.services.repository.readings(world.device);
        assert!(!readings.contains_key(&FieldId::Cpu));

        let off = world
            .call(
                Method::PATCH,
                "/sharing",
                Some(&world.user),
                Some(json!({ "fields": { "health.memory": { "shared": true } } })),
            )
            .await;
        assert_eq!(off.body["code"], "FIELD_OFF_ON_DEVICE");
        let typo = world
            .call(
                Method::PATCH,
                "/sharing",
                Some(&world.user),
                Some(json!({ "fields": { "health.cpu": { "shard": true } } })),
            )
            .await;
        assert_eq!(typo.status, StatusCode::BAD_REQUEST);
    }

    /// #37: a device's containers come back once its owner shares them.
    #[tokio::test]
    async fn returns_the_containers_a_device_reports() {
        let world = world().await;
        let shared = world
            .call(
                Method::PATCH,
                "/sharing",
                Some(&world.user),
                Some(json!({ "fields": { "containers.list": { "shared": true } } })),
            )
            .await;
        assert_eq!(shared.status, StatusCode::OK, "{}", shared.body);
        let device = world.services.repository.device(world.device);
        let container = BTreeMap::from(
            [
                ("engine", "docker"),
                ("name", "web"),
                ("image", "ghcr.io/host39/taskies:0.3"),
                ("state", "running"),
                ("restarts", "2"),
                ("app", "taskies"),
            ]
            .map(|(column, cell)| (column.to_owned(), cell.to_owned())),
        );
        let now = u64::try_from(world.services.clock.now().as_millisecond()).expect("positive");
        world
            .services
            .telemetry
            .ingest(
                device,
                vec![Sample {
                    time: now,
                    values: BTreeMap::from([(
                        FieldId::Containers,
                        Reported::Records(vec![container]),
                    )]),
                }],
                now,
            )
            .await
            .expect("stored");
        let telemetry = world
            .call(Method::GET, "/telemetry", Some(&world.admin), None)
            .await;
        let containers = field(&telemetry.body, "containers.list");
        assert_eq!(containers["status"], "shared");
        assert_eq!(
            containers["value"],
            json!([{
                "engine": "docker", "name": "web", "image": "ghcr.io/host39/taskies:0.3",
                "state": "running", "restarts": "2", "app": "taskies",
            }])
        );
    }
}
