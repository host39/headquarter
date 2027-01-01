//! Apps (#35, #39, #46). Apps come from the hub's apps file, so no route creates, changes or
//! deletes one.
//!
//! | Route | Who |
//! | --- | --- |
//! | `GET /api/v1/apps` | Everyone, signed in or not: the apps at their level and below |
//! | `GET /api/v1/apps/{appKey}` | Whoever sees the app |
//! | `GET /api/v1/apps/{appKey}/icon` | Whoever sees the app |
//! | `PUT /api/v1/apps/{appKey}/pin` | Signed-in people who see the app |
//! | `DELETE /api/v1/apps/{appKey}/pin` | Signed-in people who see the app |
//! | `GET /api/v1/apps/{appKey}/logs` | Administrators |
//! | `GET /api/v1/apps/{appKey}/logs/stream` | Administrators |
//! | `GET /api/v1/app-configuration` | Administrators |
//! | `GET /api/v1/app-configuration/containers` | Administrators |
//!
//! An app the caller may not see answers `404`, as if it did not exist. Administrators also get
//! each app's `details`: access level, health check and its last answer, log source, and the
//! devices and containers it runs in (#99).

use std::fs::File;
use std::io::Read;

use axum::Json;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::IntoResponse;
use headquarter_contracts::{
    AppConfigurationDto, AppDto, AppLogsResponseDto, DetailsResponse, DetectedContainerDto,
    ErrorResponse, ListResponse, LogLevel,
};
use headquarter_core::{Caller, DomainError, Level, Links, LogRequest};
use headquarter_middleware::{HttpError, Identity, PathParams, QueryParams, RsAuth, guard};
use serde::Deserialize;
use utoipa::IntoParams;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::config::AppState;
use crate::routes::apps::serializer::{app, configuration, detected};
use crate::routes::logs::{line, status, time};
use crate::routes::telemetry::serializer::to_level;

mod pin_preferences;
pub mod serializer;
pub mod stream;

pub use crate::routes::apps::stream::STREAMS;

/// Bytes an icon file may hold.
const MAX_ICON: u64 = 512 * 1024;

pub fn router(auth: &RsAuth) -> OpenApiRouter<AppState> {
    let open = OpenApiRouter::new()
        .routes(routes!(list_apps))
        .routes(routes!(get_app))
        .routes(routes!(get_icon))
        .layer(guard(auth, Level::Guest));
    // App logs answer 404 for an app hidden from the caller before they answer 403, so they sit
    // behind the User level and the service checks the rest.
    let signed_in = OpenApiRouter::new()
        .routes(routes!(pin_app, unpin_app))
        .routes(routes!(get_app_logs))
        .routes(routes!(stream::stream_app_logs))
        .layer(guard(auth, Level::User));
    let administrators = OpenApiRouter::new()
        .routes(routes!(get_configuration))
        .routes(routes!(list_detected))
        .layer(guard(auth, Level::Administrator));
    open.merge(signed_in)
        .merge(administrators)
        .merge(pin_preferences::router(auth))
}

#[utoipa::path(
    get,
    path = "/api/v1/apps",
    tag = "apps",
    responses(
        (status = OK, description = "The apps the caller may see, sorted by name: Public for signed-out guests, and each higher level adds its own", body = ListResponse<AppDto>)
    )
)]
pub async fn list_apps(
    State(state): State<AppState>,
    Identity(caller): Identity,
) -> Result<Json<ListResponse<AppDto>>, HttpError> {
    let links = links(&state, &caller).await?;
    let items: Vec<AppDto> = state
        .apps
        .list(&caller)
        .await?
        .into_iter()
        .map(|view| app(view, &caller, &links))
        .collect();
    Ok(Json(ListResponse {
        total: items.len() as u64,
        items,
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/apps/{appKey}",
    tag = "apps",
    params(("appKey" = String, Path, description = "The app's key in the apps file")),
    responses(
        (status = OK, description = "The app's details; `details`, with the devices and containers the app runs in, only for administrators", body = DetailsResponse<AppDto>),
        (status = NOT_FOUND, description = "No such app the caller may see", body = ErrorResponse)
    )
)]
pub async fn get_app(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(key): PathParams<String>,
) -> Result<Json<DetailsResponse<AppDto>>, HttpError> {
    let view = state.apps.get(&caller, &key).await?;
    let links = links(&state, &caller).await?;
    Ok(Json(DetailsResponse {
        data: app(view, &caller, &links),
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/apps/{appKey}/icon",
    tag = "apps",
    params(("appKey" = String, Path, description = "The app's key in the apps file")),
    responses(
        (status = OK, description = "The app's icon file: `image/svg+xml` or `image/png`", content_type = "image/*"),
        (status = NOT_FOUND, description = "No such app the caller may see, or it has no icon file", body = ErrorResponse)
    )
)]
pub async fn get_icon(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(key): PathParams<String>,
) -> Result<impl IntoResponse, HttpError> {
    let path = state.apps.icon(&caller, &key)?;
    let content_type = if path.to_lowercase().ends_with(".svg") {
        "image/svg+xml"
    } else {
        "image/png"
    };
    let read = path.clone();
    let bytes = tokio::task::spawn_blocking(move || icon(&read))
        .await
        .map_err(|error| DomainError::internal("api.apps.icon.join", error))?
        .map_err(|error| {
            tracing::warn!(app = %key, path, error = %error, "api.apps.icon.unreadable");
            DomainError::not_found("Icon file", key.as_str())
        })?;
    // The API's content security policy (`default-src 'none'`) keeps scripts in an SVG inert.
    Ok((
        [
            (CONTENT_TYPE, content_type),
            (CACHE_CONTROL, "private, max-age=300"),
        ],
        bytes,
    ))
}

#[utoipa::path(
    put,
    path = "/api/v1/apps/{appKey}/pin",
    tag = "apps",
    params(("appKey" = String, Path, description = "The app's key in the apps file")),
    responses(
        (status = OK, description = "The app, pinned for the caller", body = DetailsResponse<AppDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such app the caller may see", body = ErrorResponse)
    )
)]
pub async fn pin_app(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(key): PathParams<String>,
) -> Result<Json<DetailsResponse<AppDto>>, HttpError> {
    let view = state.apps.pin(&caller, &key).await?;
    let links = links(&state, &caller).await?;
    Ok(Json(DetailsResponse {
        data: app(view, &caller, &links),
    }))
}

#[utoipa::path(
    delete,
    path = "/api/v1/apps/{appKey}/pin",
    tag = "apps",
    params(("appKey" = String, Path, description = "The app's key in the apps file")),
    responses(
        (status = OK, description = "The app, no longer pinned for the caller", body = DetailsResponse<AppDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such app the caller may see", body = ErrorResponse)
    )
)]
pub async fn unpin_app(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(key): PathParams<String>,
) -> Result<Json<DetailsResponse<AppDto>>, HttpError> {
    let view = state.apps.unpin(&caller, &key).await?;
    let links = links(&state, &caller).await?;
    Ok(Json(DetailsResponse {
        data: app(view, &caller, &links),
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/app-configuration",
    tag = "apps",
    responses(
        (status = OK, description = "Every app, the count at each access level, and the apps file: its path, when it last loaded, and its error (the hub keeps the last good list meanwhile)", body = DetailsResponse<AppConfigurationDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse)
    )
)]
pub async fn get_configuration(
    State(state): State<AppState>,
    Identity(caller): Identity,
) -> Result<Json<DetailsResponse<AppConfigurationDto>>, HttpError> {
    let view = state.apps.configuration(&caller).await?;
    let links = links(&state, &caller).await?;
    Ok(Json(DetailsResponse {
        data: configuration(view, &caller, &links, state.logs.enabled()),
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/app-configuration/containers",
    tag = "apps",
    responses(
        (status = OK, description = "Containers the devices report that no app links to, sorted by device and name, so the administrator can add them to the apps file; they never show as apps by themselves. Only devices whose owner shares `containers.list`", body = ListResponse<DetectedContainerDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse)
    )
)]
pub async fn list_detected(
    State(state): State<AppState>,
    Identity(caller): Identity,
) -> Result<Json<ListResponse<DetectedContainerDto>>, HttpError> {
    let items: Vec<DetectedContainerDto> = state
        .containers
        .detected(&caller)
        .await?
        .into_iter()
        .map(detected)
        .collect();
    Ok(Json(ListResponse {
        total: items.len() as u64,
        items,
    }))
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default, rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct AppLogsQuery {
    /// RFC 3339; default 24 hours before `to`.
    from: Option<String>,
    /// RFC 3339, exclusive; default now.
    to: Option<String>,
    /// The lowest level shown; default every level.
    #[param(value_type = Option<LogLevel>)]
    minimum: Option<LogLevel>,
    /// Words or a phrase in the message, case ignored.
    search: Option<String>,
    /// 1 to 1000; default 200.
    limit: Option<u32>,
}

#[utoipa::path(
    get,
    path = "/api/v1/apps/{appKey}/logs",
    tag = "apps",
    params(("appKey" = String, Path, description = "The app's key in the apps file"), AppLogsQuery),
    responses(
        (status = OK, description = "The newest lines first of the containers the app runs in, from devices whose owner shares Docker or Podman logs; `status` explains an empty list: `off` (no log storage), `notLinked`, `sourceOff`, `notShared`", body = DetailsResponse<AppLogsResponseDto>),
        (status = BAD_REQUEST, description = "A bad time, range or limit", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such app the caller may see", body = ErrorResponse)
    )
)]
pub async fn get_app_logs(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(key): PathParams<String>,
    QueryParams(query): QueryParams<AppLogsQuery>,
) -> Result<Json<DetailsResponse<AppLogsResponseDto>>, HttpError> {
    let request = LogRequest {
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
    };
    let logs = state.containers.logs(&caller, &key, request).await?;
    Ok(Json(DetailsResponse {
        data: AppLogsResponseDto {
            app_key: key,
            status: status(logs.status),
            lines: logs.lines.into_iter().map(line).collect(),
        },
    }))
}

/// Every app's links for an administrator; nothing for anyone else, who sees no details.
async fn links(state: &AppState, caller: &Caller) -> Result<Links, HttpError> {
    if caller.reaches(Level::Administrator) {
        Ok(state.containers.links(caller).await?)
    } else {
        Ok(Links::default())
    }
}

/// Reads an icon file up to [`MAX_ICON`] bytes.
fn icon(path: &str) -> std::io::Result<Vec<u8>> {
    let file = File::open(path)?;
    if file.metadata()?.len() > MAX_ICON {
        return Err(std::io::Error::other("larger than 512 KiB"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_ICON).read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use axum::Router;
    use axum::body::Body;
    use axum::http::header::AUTHORIZATION;
    use axum::http::{Method, Request, StatusCode};
    use headquarter_core::{Clock, DeviceRepository, Enroll, FieldChange, NewToken, SharingUpdate};
    use headquarter_protocol::{
        DevicePolicy, FieldId, KeyHash, Level as LogLevel, Line, Logs, Platform, Sample, Source,
        Value,
    };
    use http_body_util::BodyExt;
    use rsauth::Role;
    use serde_json::json;
    use tower::ServiceExt;
    use uuid::Uuid;

    use super::*;
    use crate::helpers::testing::{
        Account, Services, TestResponse, account, administrator, auth, config, send, services,
        with_services,
    };

    struct World {
        app: Router,
        auth: RsAuth,
        services: Services,
        admin: Account,
        manager: Account,
        user: Account,
        icon: std::path::PathBuf,
    }

    async fn world() -> World {
        let auth = auth().await;
        let admin = administrator(&auth).await;
        let manager = account(&auth, &admin, "manager", Role::Manager).await;
        let user = account(&auth, &admin, "user", Role::User).await;
        let services = services();
        let icon = std::env::temp_dir().join(format!("headquarter-icon-{}.svg", Uuid::now_v7()));
        std::fs::write(&icon, "<svg xmlns=\"http://www.w3.org/2000/svg\"/>").expect("icon");
        let file = format!(
            "apps:
  wiki:
    name: Wiki
    description: Household notes.
    address: https://wiki.home.example
    icon: wiki
    access: public
  grafana:
    name: Grafana
    address: https://grafana.home.example
    icon: {}
    access: managers
    health: /api/health
  vault:
    name: Vaultwarden
    address: https://vault.home.example
    access: administrators
    logs:
      device: 01937c1e-0000-7000-8000-000000000001
      source: docker
      container: vaultwarden
      keep_days: 7
  notes:
    name: Notes
    address: https://notes.home.example
",
            icon.display()
        );
        assert_eq!(services.apps.load(&file).await.expect("load"), None);
        World {
            app: with_services(config(), auth.clone(), services.clone()),
            auth,
            services,
            admin,
            manager,
            user,
            icon,
        }
    }

    impl World {
        async fn call(
            &self,
            method: Method,
            path: &str,
            account: Option<&Account>,
        ) -> TestResponse {
            let mut request = Request::builder().method(method).uri(path);
            if let Some(account) = account {
                request = request.header(AUTHORIZATION, format!("Bearer {}", account.token));
            }
            send(
                self.app.clone(),
                request.body(Body::empty()).expect("request"),
            )
            .await
        }

        async fn keys(&self, account: Option<&Account>) -> Vec<String> {
            let response = self.call(Method::GET, "/api/v1/apps", account).await;
            assert_eq!(response.status, StatusCode::OK);
            response.body["items"]
                .as_array()
                .expect("items")
                .iter()
                .map(|item| item["key"].as_str().expect("key").to_owned())
                .collect()
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.icon);
        }
    }

    #[tokio::test]
    async fn each_level_lists_its_apps_and_the_api_hides_the_rest() {
        let world = world().await;
        assert_eq!(world.keys(None).await, ["wiki"]);
        assert_eq!(world.keys(Some(&world.user)).await, ["notes", "wiki"]);
        assert_eq!(
            world.keys(Some(&world.manager)).await,
            ["grafana", "notes", "wiki"]
        );
        assert_eq!(
            world.keys(Some(&world.admin)).await,
            ["grafana", "notes", "vault", "wiki"]
        );
        for (account, path) in [
            (None, "/api/v1/apps/notes"),
            (Some(&world.user), "/api/v1/apps/grafana"),
            (Some(&world.user), "/api/v1/apps/grafana/icon"),
            (Some(&world.manager), "/api/v1/apps/vault"),
        ] {
            let response = world.call(Method::GET, path, account).await;
            assert_eq!(response.status, StatusCode::NOT_FOUND, "{path}");
        }
    }

    #[tokio::test]
    async fn details_are_for_administrators() {
        let world = world().await;
        let guest = world.call(Method::GET, "/api/v1/apps/wiki", None).await;
        assert_eq!(
            guest.body["data"],
            json!({
                "key": "wiki",
                "name": "Wiki",
                "description": "Household notes.",
                "address": "https://wiki.home.example/",
                "icon": "wiki",
                "iconUrl": null,
                "newTab": false,
                "status": null,
                "pinned": false,
                "details": null,
            })
        );
        let manager = world
            .call(Method::GET, "/api/v1/apps/grafana", Some(&world.manager))
            .await;
        assert_eq!(manager.body["data"]["details"], json!(null));
        assert_eq!(manager.body["data"]["iconUrl"], "/api/v1/apps/grafana/icon");
        let admin = world
            .call(Method::GET, "/api/v1/apps/vault", Some(&world.admin))
            .await;
        assert_eq!(
            admin.body["data"]["details"],
            json!({
                "access": "administrators",
                "healthCheck": null,
                "health": null,
                "logs": {
                    "deviceId": "01937c1e-0000-7000-8000-000000000001",
                    "source": "docker",
                    "name": "vaultwarden",
                    "keepDays": 7,
                },
                "containers": [{
                    "deviceId": "01937c1e-0000-7000-8000-000000000001",
                    "deviceName": null,
                    "status": "unknown",
                    "container": null,
                }],
            })
        );
    }

    /// An active Linux server the administrator owns, sharing its containers and Docker logs,
    /// that reports `jellyfin` (the media app's configured container), `wiki-1` (labelled wiki)
    /// and `grafana` (no app), with one line from each.
    async fn running(world: &World) -> Uuid {
        let services = &world.services;
        let admin = Caller::Account {
            id: world.admin.id,
            level: Level::Administrator,
        };
        let (token, _) = services
            .devices
            .create_token(
                &admin,
                NewToken {
                    name: Some("NAS".to_owned()),
                    platform: Some(Platform::Linux),
                    owner: Some(world.admin.id),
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
                        fields: [FieldId::Containers, FieldId::DockerLogs].into(),
                        ..Default::default()
                    },
                    sent: 0,
                },
                key: KeyHash([1; 32]),
                address: None,
            })
            .await
            .expect("enrolled");
        let on = FieldChange {
            shared: Some(true),
            ..FieldChange::default()
        };
        services
            .telemetry
            .share(
                &admin,
                device.id,
                SharingUpdate {
                    fields: [
                        (FieldId::Containers.id().to_owned(), on),
                        (FieldId::DockerLogs.id().to_owned(), on),
                    ]
                    .into(),
                    ..SharingUpdate::default()
                },
            )
            .await
            .expect("shared");
        let device = services
            .repository
            .get(device.id)
            .await
            .expect("get")
            .expect("device");
        let file = format!(
            "apps:
  media:
    name: Media
    address: https://media.home.example
    access: managers
    logs:
      device: {}
      source: docker
      container: jellyfin
  wiki:
    name: Wiki
    address: https://wiki.home.example
    access: public
  vault:
    name: Vaultwarden
    address: https://vault.home.example
    access: administrators
",
            device.id
        );
        assert_eq!(services.apps.load(&file).await.expect("load"), None);
        let now = u64::try_from(services.clock.now().as_millisecond()).expect("time");
        let containers = [
            ("jellyfin", None),
            ("wiki-1", Some("wiki")),
            ("grafana", None),
        ];
        let rows = containers
            .iter()
            .map(|(name, label)| {
                let mut row = BTreeMap::from([
                    ("engine".to_owned(), "docker".to_owned()),
                    ("name".to_owned(), (*name).to_owned()),
                    ("image".to_owned(), format!("example/{name}:1")),
                    ("state".to_owned(), "running".to_owned()),
                    ("restarts".to_owned(), "1".to_owned()),
                ]);
                if let Some(label) = label {
                    row.insert("app".to_owned(), (*label).to_owned());
                }
                row
            })
            .collect();
        services
            .telemetry
            .ingest(
                device.clone(),
                vec![Sample {
                    time: now,
                    values: [(FieldId::Containers, Value::Records(rows))].into(),
                }],
                now,
            )
            .await
            .expect("report");
        let lines = containers
            .iter()
            .map(|(name, label)| Line {
                time: now - 1_000,
                level: LogLevel::Info,
                source: Source::Docker,
                name: (*name).to_owned(),
                path: None,
                message: format!("{name} started"),
                extra: label
                    .map(|label| BTreeMap::from([("app".to_owned(), label.to_owned())]))
                    .unwrap_or_default(),
            })
            .collect();
        services
            .logs
            .ingest(
                &device,
                Logs {
                    lines,
                    dropped: 0,
                    sent: now,
                },
                &services.apps.tags(),
            )
            .await
            .expect("logs");
        device.id
    }

    #[tokio::test]
    async fn administrators_see_where_apps_run() {
        let world = world().await;
        let device = running(&world).await;
        let media = world
            .call(Method::GET, "/api/v1/apps/media", Some(&world.admin))
            .await;
        assert_eq!(
            media.body["data"]["details"]["containers"],
            json!([{
                "deviceId": device.to_string(),
                "deviceName": "NAS",
                "status": "found",
                "container": {
                    "engine": "docker",
                    "name": "jellyfin",
                    "image": "example/jellyfin:1",
                    "state": "running",
                    "restarts": 1,
                },
            }])
        );
        let list = world
            .call(Method::GET, "/api/v1/apps", Some(&world.admin))
            .await;
        let wiki = list.body["items"]
            .as_array()
            .expect("items")
            .iter()
            .find(|item| item["key"] == "wiki")
            .expect("wiki");
        assert_eq!(
            wiki["details"]["containers"][0]["container"]["name"],
            "wiki-1"
        );
        let manager = world
            .call(Method::GET, "/api/v1/apps/media", Some(&world.manager))
            .await;
        assert_eq!(manager.body["data"]["details"], json!(null));

        let detected = world
            .call(
                Method::GET,
                "/api/v1/app-configuration/containers",
                Some(&world.admin),
            )
            .await;
        assert_eq!(detected.status, StatusCode::OK);
        assert_eq!(detected.body["total"], 1);
        assert_eq!(detected.body["items"][0]["container"]["name"], "grafana");
        assert_eq!(detected.body["items"][0]["deviceName"], "NAS");
        let refused = world
            .call(
                Method::GET,
                "/api/v1/app-configuration/containers",
                Some(&world.manager),
            )
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn app_logs_are_for_administrators() {
        let world = world().await;
        running(&world).await;
        let logs = world
            .call(Method::GET, "/api/v1/apps/media/logs", Some(&world.admin))
            .await;
        assert_eq!(logs.status, StatusCode::OK);
        assert_eq!(logs.body["data"]["appKey"], "media");
        assert_eq!(logs.body["data"]["status"], "collecting");
        let lines = logs.body["data"]["lines"].as_array().expect("lines");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["message"], "jellyfin started");
        assert_eq!(lines[0]["extra"]["app"], "media");
        let unlinked = world
            .call(Method::GET, "/api/v1/apps/vault/logs", Some(&world.admin))
            .await;
        assert_eq!(unlinked.body["data"]["status"], "notLinked");
        let filtered = world
            .call(
                Method::GET,
                "/api/v1/apps/wiki/logs?minimum=error",
                Some(&world.admin),
            )
            .await;
        assert_eq!(filtered.body["data"]["lines"], json!([]));
        let bad = world
            .call(
                Method::GET,
                "/api/v1/apps/wiki/logs?limit=0",
                Some(&world.admin),
            )
            .await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST);

        for (path, account, status) in [
            (
                "/api/v1/apps/media/logs",
                Some(&world.manager),
                StatusCode::FORBIDDEN,
            ),
            (
                "/api/v1/apps/media/logs",
                Some(&world.user),
                StatusCode::NOT_FOUND,
            ),
            (
                "/api/v1/apps/vault/logs",
                Some(&world.manager),
                StatusCode::NOT_FOUND,
            ),
            ("/api/v1/apps/wiki/logs", None, StatusCode::UNAUTHORIZED),
            (
                "/api/v1/apps/media/logs/stream",
                Some(&world.manager),
                StatusCode::FORBIDDEN,
            ),
            (
                "/api/v1/apps/wiki/logs/stream",
                None,
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let response = world.call(Method::GET, path, account).await;
            assert_eq!(response.status, status, "{path}");
        }
    }

    #[tokio::test]
    async fn streams_app_logs_as_events() {
        let world = world().await;
        running(&world).await;
        let request = Request::builder()
            .uri("/api/v1/apps/media/logs/stream")
            .header(AUTHORIZATION, format!("Bearer {}", world.admin.token))
            .body(Body::empty())
            .expect("request");
        let response = world.app.clone().oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_TYPE], "text/event-stream");
        let mut body = response.into_body();
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), body.frame())
            .await
            .expect("first event in time")
            .expect("frame")
            .expect("data");
        let text = String::from_utf8(frame.into_data().expect("data").to_vec()).expect("utf-8");
        assert!(
            text.starts_with("event: status\ndata: {\"status\":\"collecting\"}"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn a_stream_ends_with_its_session() {
        let world = world().await;
        running(&world).await;
        let request = Request::builder()
            .uri("/api/v1/apps/media/logs/stream")
            .header(AUTHORIZATION, format!("Bearer {}", world.admin.token))
            .body(Body::empty())
            .expect("request");
        let response = world.app.clone().oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);

        let service = world.auth.service();
        let principal = service.verify(&world.admin.token).await.expect("session");
        let sessions = world.auth.sessions().expect("sessions are on");
        sessions.logout(&principal).await.expect("signed out");

        let rest = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            response.into_body().collect(),
        )
        .await
        .expect("the stream ends")
        .expect("body")
        .to_bytes();
        let text = String::from_utf8(rest.to_vec()).expect("utf-8");
        assert!(
            text.ends_with(
                "event: error\ndata: {\"message\":\"Your session has ended. Sign in again.\"}\n\n"
            ),
            "{text}"
        );
    }

    #[tokio::test]
    async fn serves_icon_files() {
        let world = world().await;
        let response = world
            .call(
                Method::GET,
                "/api/v1/apps/grafana/icon",
                Some(&world.manager),
            )
            .await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.headers[CONTENT_TYPE], "image/svg+xml");
        assert_eq!(
            response.headers["content-security-policy"],
            "default-src 'none'; frame-ancestors 'none'"
        );
        let builtin = world
            .call(Method::GET, "/api/v1/apps/wiki/icon", None)
            .await;
        assert_eq!(builtin.status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn signed_in_people_pin_apps_they_see() {
        let world = world().await;
        let pinned = world
            .call(Method::PUT, "/api/v1/apps/notes/pin", Some(&world.user))
            .await;
        assert_eq!(pinned.status, StatusCode::OK);
        assert_eq!(pinned.body["data"]["pinned"], true);
        let list = world
            .call(Method::GET, "/api/v1/apps", Some(&world.manager))
            .await;
        assert!(
            list.body["items"]
                .as_array()
                .expect("items")
                .iter()
                .all(|item| item["pinned"] == false),
            "pins are per person"
        );
        let hidden = world
            .call(Method::PUT, "/api/v1/apps/vault/pin", Some(&world.user))
            .await;
        assert_eq!(hidden.status, StatusCode::NOT_FOUND);
        let guest = world.call(Method::PUT, "/api/v1/apps/wiki/pin", None).await;
        assert_eq!(guest.status, StatusCode::UNAUTHORIZED);
        let unpinned = world
            .call(Method::DELETE, "/api/v1/apps/notes/pin", Some(&world.user))
            .await;
        assert_eq!(unpinned.body["data"]["pinned"], false);
    }

    #[tokio::test]
    async fn app_configuration_is_for_administrators() {
        let world = world().await;
        let guest = world
            .call(Method::GET, "/api/v1/app-configuration", None)
            .await;
        assert_eq!(guest.status, StatusCode::UNAUTHORIZED);
        let manager = world
            .call(
                Method::GET,
                "/api/v1/app-configuration",
                Some(&world.manager),
            )
            .await;
        assert_eq!(manager.status, StatusCode::FORBIDDEN);

        world
            .services
            .apps
            .load("apps:\n  wiki:\n    name: Wiki\n")
            .await
            .expect("load");
        let admin = world
            .call(Method::GET, "/api/v1/app-configuration", Some(&world.admin))
            .await;
        assert_eq!(admin.status, StatusCode::OK);
        let data = &admin.body["data"];
        assert_eq!(data["path"], "/etc/headquarter/apps.yaml");
        assert!(data["loadedAt"].is_string());
        assert!(data["error"]["message"].is_string());
        assert!(data["error"]["line"].is_number());
        assert_eq!(data["logsEnabled"], true);
        assert_eq!(
            data["counts"],
            json!({ "public": 1, "signedIn": 1, "managers": 1, "administrators": 1 })
        );
        assert_eq!(data["apps"].as_array().expect("apps").len(), 4);
    }

    #[tokio::test]
    async fn log_storage_is_for_administrators() {
        let world = world().await;
        let manager = world
            .call(Method::GET, "/api/v1/settings/logs", Some(&world.manager))
            .await;
        assert_eq!(manager.status, StatusCode::FORBIDDEN);
        let admin = world
            .call(Method::GET, "/api/v1/settings/logs", Some(&world.admin))
            .await;
        assert_eq!(
            admin.body["data"],
            json!({ "enabled": true, "defaultDays": 14, "capMb": 1024, "usedMb": 0 })
        );
    }
}
