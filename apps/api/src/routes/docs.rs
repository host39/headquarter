//! OpenAPI document (`/doc`) and Swagger UI (`/ui`). See `docs/openapi.md`.

use std::sync::Arc;

use axum::http::header::CONTENT_SECURITY_POLICY;
use axum::response::Html;
use axum::routing::get;
use axum::{Json, Router};
use headquarter_contracts::ErrorResponse;
use utoipa::OpenApi;
use utoipa::openapi::OpenApi as OpenApiDocument;

use crate::config::AppState;

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Headquarter API",
        version = "0.0.0",
        description = "HTTP API built from the Headquarter starter."
    ),
    tags(
        (name = "health", description = "Liveness and readiness checks"),
        (name = "devices", description = "Enrollment tokens and device administration"),
        (name = "telemetry", description = "What devices report and what their owners share"),
        (name = "logs", description = "Device log lines and the log file paths administrators add"),
        (name = "commands", description = "Changes sent to devices, their approval and results, and the Activity log"),
        (name = "alerts", description = "What the alert rules found wrong, its acknowledgement, silences and channels"),
        (name = "releases", description = "Signed agent releases the hub holds for agent updates")
    ),
    components(schemas(ErrorResponse))
)]
pub struct ApiDoc;

/// Swagger UI loads its assets from a CDN, pinned by Subresource Integrity; only the spec is served
/// by the API. `validatorUrl: null` keeps the page from sending the spec address to
/// validator.swagger.io.
const SWAGGER_UI: &str = r##"<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Headquarter API</title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/swagger-ui.css" integrity="sha384-wxLW6kwyHktdDGr6Pv1zgm/VGJh99lfUbzSn6HNHBENZlCN7W602k9VkGdxuFvPn" crossorigin="anonymous" />
  </head>
  <body>
    <div id="swagger-ui"></div>
    <script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/swagger-ui-bundle.js" integrity="sha384-wmyclcVGX/WhUkdkATwhaK1X1JtiNrr2EoYJ+diV3vj4v6OC5yCeSu+yW13SYJep" crossorigin="anonymous"></script>
    <script>
      window.ui = SwaggerUIBundle({ url: "/doc", dom_id: "#swagger-ui", validatorUrl: null });
    </script>
  </body>
</html>
"##;

/// Allows the two CDN assets and the inline script above by its hash; change both together.
const SWAGGER_UI_POLICY: &str = "default-src 'none'; \
    script-src https://cdn.jsdelivr.net 'sha256-L8BUcjU8N8xcsB8eQeDfVNNh8jgCI9maS4NezNq7wJQ='; \
    style-src https://cdn.jsdelivr.net; img-src 'self' data:; connect-src 'self'; \
    base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

pub fn router(openapi: OpenApiDocument) -> Router<AppState> {
    let openapi = Arc::new(openapi);
    Router::new()
        .route(
            "/doc",
            get(move || {
                let openapi = Arc::clone(&openapi);
                async move { Json(openapi) }
            }),
        )
        .route(
            "/ui",
            get(|| async {
                (
                    [(CONTENT_SECURITY_POLICY, SWAGGER_UI_POLICY)],
                    Html(SWAGGER_UI),
                )
            }),
        )
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use axum::http::header::CONTENT_SECURITY_POLICY;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    use crate::helpers::testing::{app, get};
    use crate::routes::docs::{SWAGGER_UI, SWAGGER_UI_POLICY};

    #[tokio::test]
    async fn serves_the_openapi_document() {
        let response = get(app().await, "/doc").await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.body["info"]["title"], "Headquarter API");
        assert_eq!(
            response.body["info"]["license"]["name"],
            "PolyForm-Noncommercial-1.0.0"
        );
        assert!(response.body["paths"]["/health/ready"].is_object());
        assert!(response.body["components"]["schemas"]["ErrorResponse"].is_object());
        assert!(response.body["paths"]["/api/auth/setup"].is_object());
        assert!(response.body["paths"]["/api/admin/users"].is_object());
        assert!(response.body["components"]["securitySchemes"]["bearerAuth"].is_object());
        let security = |path: &str| response.body["paths"][path]["get"]["security"].clone();
        assert_eq!(security("/api/v1/devices"), json!([{ "bearerAuth": [] }]));
        assert_eq!(security("/api/v1/apps"), json!([{}, { "bearerAuth": [] }]));
    }

    #[tokio::test]
    async fn serves_swagger_ui_with_its_own_policy() {
        let response = get(app().await, "/ui").await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.headers[CONTENT_SECURITY_POLICY], SWAGGER_UI_POLICY);
    }

    #[test]
    fn the_policy_allows_the_inline_script() {
        let (_, rest) = SWAGGER_UI.split_once("<script>").expect("inline script");
        let (script, _) = rest.split_once("</script>").expect("closed script");
        let hash = STANDARD.encode(Sha256::digest(script));
        assert!(SWAGGER_UI_POLICY.contains(&format!("'sha256-{hash}'")));
    }

    #[tokio::test]
    async fn json_routes_get_the_default_policy() {
        let response = get(app().await, "/doc").await;
        assert_eq!(
            response.headers[CONTENT_SECURITY_POLICY],
            "default-src 'none'; frame-ancestors 'none'"
        );
        assert_eq!(response.headers["x-content-type-options"], "nosniff");
    }
}
