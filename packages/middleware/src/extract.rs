//! Request extractors that fail with the shared error body instead of axum's plain text.

use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::StatusCode;
use axum::http::request::Parts;
use headquarter_contracts::ErrorResponse;
use headquarter_core::DomainError;
use serde::de::DeserializeOwned;

use crate::error_handler::HttpError;

/// JSON request body. Use instead of `axum::Json` in handlers so malformed bodies get a `400`
/// with `code: VALIDATION_ERROR`, oversized bodies a `413`, and a missing content type a `415`.
#[derive(Clone, Copy, Debug, Default)]
pub struct JsonBody<T>(pub T);

impl<S, T> FromRequest<S> for JsonBody<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = HttpError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(request, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(reject(&rejection)),
        }
    }
}

/// Path parameters. Use instead of `axum::extract::Path` so an id that does not parse gets a `400`
/// with `code: VALIDATION_ERROR`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PathParams<T>(pub T);

impl<S, T> FromRequestParts<S> for PathParams<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = HttpError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Path::<T>::from_request_parts(parts, state).await {
            Ok(Path(value)) => Ok(Self(value)),
            Err(rejection) if rejection.status().is_server_error() => Err(DomainError::internal(
                "middleware.path.mismatched",
                rejection.body_text(),
            )
            .into()),
            Err(rejection) => Err(DomainError::validation(rejection.body_text()).into()),
        }
    }
}

/// Query string. Use instead of `axum::extract::Query` so a value that does not parse gets a `400`
/// with `code: VALIDATION_ERROR`.
#[derive(Clone, Copy, Debug, Default)]
pub struct QueryParams<T>(pub T);

impl<S, T> FromRequestParts<S> for QueryParams<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = HttpError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(Self(value)),
            Err(rejection) => Err(DomainError::validation(rejection.body_text()).into()),
        }
    }
}

fn reject(rejection: &JsonRejection) -> HttpError {
    match rejection.status() {
        StatusCode::PAYLOAD_TOO_LARGE => HttpError::Status {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            body: Box::new(ErrorResponse::new(
                "Request body is too large.",
                "PAYLOAD_TOO_LARGE",
            )),
        },
        StatusCode::UNSUPPORTED_MEDIA_TYPE => HttpError::Status {
            status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
            body: Box::new(ErrorResponse::new(
                "Request body must be JSON (Content-Type: application/json).",
                "UNSUPPORTED_MEDIA_TYPE",
            )),
        },
        _ => DomainError::validation(rejection.body_text()).into(),
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::routing::{get, post};
    use http_body_util::BodyExt;
    use serde::Deserialize;
    use tower::ServiceExt;

    use super::*;

    #[derive(Deserialize)]
    struct Input {
        title: String,
    }

    async fn send(content_type: &str, body: &'static str) -> (StatusCode, serde_json::Value) {
        let app = Router::new().route(
            "/",
            post(|JsonBody(input): JsonBody<Input>| async move { input.title }),
        );
        let request = Request::builder()
            .method("POST")
            .uri("/")
            .header("content-type", content_type)
            .body(Body::from(body))
            .expect("request");
        let response = app.oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[derive(Deserialize)]
    struct Page {
        limit: u32,
    }

    #[tokio::test]
    async fn rejects_path_and_query_values_as_validation_errors() {
        let app = Router::new()
            .route(
                "/items/{id}",
                get(|PathParams(id): PathParams<u32>| async move { id.to_string() }),
            )
            .route(
                "/items",
                get(|QueryParams(page): QueryParams<Page>| async move { page.limit.to_string() }),
            );
        for (uri, expected) in [
            ("/items/7", StatusCode::OK),
            ("/items/seven", StatusCode::BAD_REQUEST),
            ("/items?limit=7", StatusCode::OK),
            ("/items?limit=seven", StatusCode::BAD_REQUEST),
        ] {
            let request = Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("request");
            let response = app.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), expected, "{uri}");
            if expected == StatusCode::BAD_REQUEST {
                let bytes = response
                    .into_body()
                    .collect()
                    .await
                    .expect("body")
                    .to_bytes();
                let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
                assert_eq!(body["code"], "VALIDATION_ERROR", "{uri}");
            }
        }
    }

    #[tokio::test]
    async fn accepts_valid_json() {
        let (status, _) = send("application/json", r#"{"title":"Hello"}"#).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn rejects_missing_fields_as_validation_errors() {
        let (status, body) = send("application/json", "{}").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "VALIDATION_ERROR");
    }

    #[tokio::test]
    async fn rejects_other_content_types() {
        let (status, body) = send("text/plain", "{}").await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(body["code"], "UNSUPPORTED_MEDIA_TYPE");
    }
}
