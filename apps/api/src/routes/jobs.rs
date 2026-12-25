//! The upkeep jobs of the hub and how they did. Administrator only.

use axum::Json;
use axum::extract::State;
use headquarter_contracts::{DetailsResponse, ErrorResponse, JobDto};
use headquarter_core::Level;
use headquarter_middleware::{RsAuth, guard};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::config::AppState;

pub fn router(auth: &RsAuth) -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_jobs))
        .layer(guard(auth, Level::Administrator))
}

#[utoipa::path(
    get,
    path = "/api/v1/jobs",
    tag = "devices",
    responses(
        (status = OK, description = "The upkeep jobs that ran since the server started", body = DetailsResponse<Vec<JobDto>>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse)
    )
)]
pub async fn list_jobs(State(state): State<AppState>) -> Json<DetailsResponse<Vec<JobDto>>> {
    let data = state
        .jobs
        .list()
        .into_iter()
        .map(|(job, runs)| JobDto {
            job: job.to_owned(),
            last_succeeded_at: runs.last_success.map(|time| time.to_string()),
            failures: runs.failures,
        })
        .collect();
    Json(DetailsResponse { data })
}
