//! An explicit list of reads for service clients. The same handlers apply the account's
//! current permissions, device ownership and field visibility to both kinds of caller.

use axum::Json;
use axum::http::{HeaderValue, header::CACHE_CONTROL};
use axum::middleware::{from_fn, map_response};
use axum::response::Response as HttpResponse;
use headquarter_contracts::{DetailsResponse, ErrorResponse};
use headquarter_middleware::{ReadIdentity, RsAuth, read_guard, require_read_only};
use serde::Serialize;
use utoipa::ToSchema;
use utoipa::openapi::RefOr;
use utoipa::openapi::response::Response;
use utoipa::openapi::security::SecurityRequirement;
use utoipa_axum::router::{OpenApiRouter, UtoipaMethodRouter};
use utoipa_axum::routes;

use crate::config::AppState;
use crate::routes::{apps, commands, devices, telemetry};

pub(super) fn router(auth: &RsAuth) -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(read(routes!(me)))
        .routes(read(routes!(devices::list_devices)))
        .routes(read(routes!(devices::get_device)))
        .routes(read(routes!(telemetry::get_telemetry)))
        .routes(read(routes!(telemetry::get_field_history)))
        .routes(read(routes!(telemetry::get_sharing)))
        .routes(read(routes!(commands::list_device_commands)))
        .routes(read(routes!(commands::get_command)))
        .routes(read(routes!(commands::list_activity)))
        .routes(read(routes!(apps::get_app_logs)))
        .layer(from_fn(require_read_only))
        .layer(read_guard(auth))
        .layer(map_response(async |mut response: HttpResponse| {
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }))
}

/// Keep the route and its documentation together without repeating the handler's parameters.
fn read(
    (schemas, mut paths, handler): UtoipaMethodRouter<AppState>,
) -> UtoipaMethodRouter<AppState> {
    paths.paths = paths
        .paths
        .into_iter()
        .map(|(path, mut item)| {
            if let Some(operation) = &mut item.get {
                if let Some(id) = &mut operation.operation_id {
                    id.insert_str(0, "mcp_");
                }
                operation.tags = Some(vec!["mcp".to_owned()]);
                operation.security = Some(vec![SecurityRequirement::new(
                    "bearerAuth",
                    Vec::<String>::new(),
                )]);
                let responses = &mut operation.responses.responses;
                if let Some(RefOr::T(response)) = responses.get_mut("401") {
                    response.description = "Missing or invalid read credential".to_owned();
                }
                responses
                    .entry("403".to_owned())
                    .or_insert_with(|| Response::new("Read scope required").into());
            }
            (path.replacen("/api/v1/", "/api/mcp/v1/", 1), item)
        })
        .collect();
    (schemas, paths, handler)
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct McpAccount {
    username: String,
    role: &'static str,
    /// True only when the token has no permissions beyond read.
    read_only: bool,
}

#[utoipa::path(
    get,
    path = "/api/v1/me",
    responses(
        (status = OK, description = "The read credential's account", body = DetailsResponse<McpAccount>),
        (status = UNAUTHORIZED, body = ErrorResponse),
        (status = FORBIDDEN, description = "Read scope required", body = ErrorResponse)
    )
)]
async fn me(user: ReadIdentity) -> Json<DetailsResponse<McpAccount>> {
    Json(DetailsResponse {
        data: McpAccount {
            username: user.username,
            role: user.role,
            read_only: true,
        },
    })
}
