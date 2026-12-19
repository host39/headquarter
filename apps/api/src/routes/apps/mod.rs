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
//! | `GET /api/v1/app-configuration` | Administrators |
//!
//! An app the caller may not see answers `404`, as if it did not exist. Administrators also get
//! each app's `details`: access level, health check and its last answer, and log source.

use std::fs::File;
use std::io::Read;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::IntoResponse;
use headquarter_contracts::{
    AppConfigurationDto, AppDto, DetailsResponse, ErrorResponse, ListResponse,
};
use headquarter_core::{DomainError, Level};
use headquarter_middleware::{HttpError, Identity, RsAuth, guard};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::config::AppState;
use crate::routes::apps::serializer::{app, configuration};

pub mod serializer;

/// Bytes an icon file may hold.
const MAX_ICON: u64 = 512 * 1024;

pub fn router(auth: &RsAuth) -> OpenApiRouter<AppState> {
    let open = OpenApiRouter::new()
        .routes(routes!(list_apps))
        .routes(routes!(get_app))
        .routes(routes!(get_icon))
        .layer(guard(auth, Level::Guest));
    let signed_in = OpenApiRouter::new()
        .routes(routes!(pin_app, unpin_app))
        .layer(guard(auth, Level::User));
    let administrators = OpenApiRouter::new()
        .routes(routes!(get_configuration))
        .layer(guard(auth, Level::Administrator));
    open.merge(signed_in).merge(administrators)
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
    let items: Vec<AppDto> = state
        .apps
        .list(&caller)
        .await?
        .into_iter()
        .map(|view| app(view, &caller))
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
        (status = OK, description = "The app's details; `details` only for administrators", body = DetailsResponse<AppDto>),
        (status = NOT_FOUND, description = "No such app the caller may see", body = ErrorResponse)
    )
)]
pub async fn get_app(
    State(state): State<AppState>,
    Identity(caller): Identity,
    Path(key): Path<String>,
) -> Result<Json<DetailsResponse<AppDto>>, HttpError> {
    let view = state.apps.get(&caller, &key).await?;
    Ok(Json(DetailsResponse {
        data: app(view, &caller),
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
    Path(key): Path<String>,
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
    Path(key): Path<String>,
) -> Result<Json<DetailsResponse<AppDto>>, HttpError> {
    let view = state.apps.pin(&caller, &key).await?;
    Ok(Json(DetailsResponse {
        data: app(view, &caller),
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
    Path(key): Path<String>,
) -> Result<Json<DetailsResponse<AppDto>>, HttpError> {
    let view = state.apps.unpin(&caller, &key).await?;
    Ok(Json(DetailsResponse {
        data: app(view, &caller),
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
    Ok(Json(DetailsResponse {
        data: configuration(view, &caller, state.logs.enabled()),
    }))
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
    use axum::Router;
    use axum::body::Body;
    use axum::http::header::AUTHORIZATION;
    use axum::http::{Method, Request, StatusCode};
    use rsauth::Role;
    use serde_json::json;
    use uuid::Uuid;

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
            app: with_services(config(), auth, services.clone()),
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
            })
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
