//! One structured log line per request.

use std::time::Instant;

use axum::extract::Request;
use axum::http::Uri;
use axum::middleware::Next;
use axum::response::Response;

use crate::request_id;

pub async fn request_logger(request: Request, next: Next) -> Response {
    let method = request.method().to_string();
    let (path, query) = logged_uri(request.uri());
    let start = Instant::now();

    let response = next.run(request).await;

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let status = response.status().as_u16();
    let request_id = request_id::current();
    let query = query.as_deref();
    let request_id = request_id.as_deref();

    match status {
        413 => tracing::warn!(
            method,
            path,
            status,
            duration_ms,
            query,
            request_id,
            "middleware.http.body-too-large"
        ),
        500.. => tracing::error!(
            method,
            path,
            status,
            duration_ms,
            query,
            request_id,
            "middleware.http.failed"
        ),
        400.. => tracing::warn!(
            method,
            path,
            status,
            duration_ms,
            query,
            request_id,
            "middleware.http.client-error"
        ),
        _ => tracing::info!(
            method,
            path,
            status,
            duration_ms,
            query,
            request_id,
            "middleware.http.ok"
        ),
    }

    response
}

fn logged_uri(uri: &Uri) -> (String, Option<String>) {
    let path = uri.path();
    // Pin preference content stays out of logs, including keys sent by older portal clients.
    let legacy_pin = path
        .strip_prefix("/api/v1/apps/")
        .and_then(|path| path.strip_suffix("/pin"))
        .is_some_and(|key| !key.contains('/'));
    let is_preference = legacy_pin
        || matches!(
            path,
            "/api/v1/app-pin-preference" | "/api/v1/app-pin-preference/confirm"
        );
    let path = if legacy_pin {
        "/api/v1/apps/{appKey}/pin"
    } else {
        path
    }
    .to_owned();
    let query = if is_preference {
        None
    } else {
        uri.query().map(str::to_owned)
    };
    (path, query)
}
