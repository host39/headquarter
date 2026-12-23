//! Agent releases the hub holds (ADR-012). The operator imports them with `server release`;
//! an update is the `agent.update` command (`/api/v1/commands`).

use axum::Json;
use axum::extract::State;
use headquarter_contracts::{
    ErrorResponse, ListResponse, ReleaseArtifactDto, ReleaseDto, ReleasePackage,
};
use headquarter_core::{Level, Release, rfc3339};
use headquarter_middleware::{HttpError, Identity, RsAuth, guard};
use headquarter_protocol::Package;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::config::AppState;

pub fn router(auth: &RsAuth) -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_releases))
        .layer(guard(auth, Level::User))
}

#[utoipa::path(
    get,
    path = "/api/v1/releases",
    tag = "releases",
    responses(
        (status = OK, description = "Releases on the hub, newest first", body = ListResponse<ReleaseDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse)
    )
)]
pub async fn list_releases(
    State(state): State<AppState>,
    Identity(caller): Identity,
) -> Result<Json<ListResponse<ReleaseDto>>, HttpError> {
    let releases = state.releases.list(&caller).await?;
    let total = releases.len() as u64;
    let items = releases
        .into_iter()
        .enumerate()
        .map(|(index, release)| release_dto(release, index == 0))
        .collect();
    Ok(Json(ListResponse { items, total }))
}

fn release_dto(release: Release, latest: bool) -> ReleaseDto {
    let artifacts = release
        .manifest
        .artifacts
        .iter()
        .map(|artifact| ReleaseArtifactDto {
            file: artifact.file.clone(),
            kind: match artifact.kind {
                Package::Tarball => ReleasePackage::Tarball,
                Package::Deb => ReleasePackage::Deb,
                Package::Apk => ReleasePackage::Apk,
                Package::Android => ReleasePackage::Android,
                Package::Exe => ReleasePackage::Exe,
                Package::Pkg => ReleasePackage::Pkg,
            },
            isa: artifact.isa.clone(),
            arch: artifact.arch.clone(),
            size: artifact.size,
            mirrored: release.files.contains(&artifact.file),
        })
        .collect();
    ReleaseDto {
        version: release.manifest.version,
        latest,
        imported_at: rfc3339(release.imported),
        artifacts,
    }
}
