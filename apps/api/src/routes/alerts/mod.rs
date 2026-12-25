//! Alerts, their rules, silences and channels (#167, ADR-019).
//!
//! | Route | Who |
//! | --- | --- |
//! | `GET /api/v1/alerts` | Signed in: administrators see every alert, others those of their own devices |
//! | `POST /api/v1/alerts/{alertId}/acknowledge` | The device's owner and administrators |
//! | `GET /api/v1/alert-rules` | Administrators |
//! | `GET`, `POST /api/v1/alert-silences`, `DELETE .../{silenceId}` | Administrators |
//! | `POST /api/v1/alert-channels/test` | Administrators |

mod serializer;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use headquarter_contracts::{
    AlertChannelTestDto, AlertDto, AlertRulesDto, AlertSilenceDto, CreateAlertSilenceRequest,
    DetailsResponse, ErrorResponse, ListResponse,
};
use headquarter_core::{AlertQuery, AlertView, DomainError, Level, NewSilence};
use headquarter_middleware::{
    HttpError, Identity, JsonBody, PathParams, QueryParams, RsAuth, guard,
};
use serde::Deserialize;
use utoipa::IntoParams;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::config::AppState;
use crate::routes::commands::{page, parse, uuid};

pub fn router(auth: &RsAuth) -> OpenApiRouter<AppState> {
    let signed_in = OpenApiRouter::new()
        .routes(routes!(list_alerts))
        .routes(routes!(acknowledge_alert))
        .layer(guard(auth, Level::User));
    let administrators = OpenApiRouter::new()
        .routes(routes!(get_alert_rules))
        .routes(routes!(list_silences, create_silence))
        .routes(routes!(end_silence))
        .routes(routes!(test_channels))
        .layer(guard(auth, Level::Administrator));
    signed_in.merge(administrators)
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default, rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct AlertsQuery {
    device_id: Option<String>,
    /// `true` for open alerts only, `false` for ended ones only.
    open: Option<bool>,
    /// Page size, 1 to 100 (default 25).
    limit: Option<u32>,
    offset: u32,
}

#[utoipa::path(
    get,
    path = "/api/v1/alerts",
    tag = "alerts",
    params(AlertsQuery),
    responses(
        (status = OK, description = "Open alerts first, then the ones that ended in the last 90 days, newest first", body = ListResponse<AlertDto>),
        (status = BAD_REQUEST, description = "Invalid query", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse)
    )
)]
pub async fn list_alerts(
    State(state): State<AppState>,
    Identity(caller): Identity,
    QueryParams(query): QueryParams<AlertsQuery>,
) -> Result<Json<ListResponse<AlertDto>>, HttpError> {
    let query = AlertQuery {
        owner: None,
        device: query
            .device_id
            .as_deref()
            .map(|id| uuid(id, "deviceId"))
            .transpose()?,
        open: query.open,
        page: page(query.limit, query.offset)?,
    };
    let result = state.alerts.list(&caller, query).await?;
    Ok(Json(ListResponse {
        total: result.total,
        items: serialize(&state, result.items).await?,
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/alerts/{alertId}/acknowledge",
    tag = "alerts",
    params(("alertId" = String, Path, description = "Alert id")),
    responses(
        (status = OK, description = "The alert, whose reminders end", body = DetailsResponse<AlertDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such alert the caller may see", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "The alert is already over", body = ErrorResponse)
    )
)]
pub async fn acknowledge_alert(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(alert_id): PathParams<String>,
) -> Result<Json<DetailsResponse<AlertDto>>, HttpError> {
    let view = state
        .alerts
        .acknowledge(&caller, parse(&alert_id, "Alert")?)
        .await?;
    let data = serialize(&state, vec![view])
        .await?
        .pop()
        .ok_or_else(|| DomainError::not_found("Alert", alert_id))?;
    Ok(Json(DetailsResponse { data }))
}

async fn serialize(state: &AppState, views: Vec<AlertView>) -> Result<Vec<AlertDto>, HttpError> {
    let people: Vec<Uuid> = views
        .iter()
        .filter_map(|view| view.alert.acknowledged_by)
        .collect();
    let names = state.commands.usernames(&people).await?;
    Ok(views
        .into_iter()
        .map(|view| serializer::alert(view, &names))
        .collect())
}

#[utoipa::path(
    get,
    path = "/api/v1/alert-rules",
    tag = "alerts",
    responses(
        (status = OK, description = "The rules in force, the state of the rules file and the channels alerts are sent to", body = DetailsResponse<AlertRulesDto>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse)
    )
)]
pub async fn get_alert_rules(
    State(state): State<AppState>,
    Identity(caller): Identity,
) -> Result<Json<DetailsResponse<AlertRulesDto>>, HttpError> {
    Ok(Json(DetailsResponse {
        data: serializer::rules(state.alerts.rules(&caller)?),
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/alert-silences",
    tag = "alerts",
    responses(
        (status = OK, description = "Silences that have not ended, the first to end first", body = DetailsResponse<Vec<AlertSilenceDto>>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse)
    )
)]
pub async fn list_silences(
    State(state): State<AppState>,
    Identity(caller): Identity,
) -> Result<Json<DetailsResponse<Vec<AlertSilenceDto>>>, HttpError> {
    let silences = state.alerts.silences(&caller).await?;
    Ok(Json(DetailsResponse {
        data: silences.into_iter().map(serializer::silence).collect(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/alert-silences",
    tag = "alerts",
    request_body = CreateAlertSilenceRequest,
    responses(
        (status = CREATED, description = "The silence", body = DetailsResponse<AlertSilenceDto>),
        (status = BAD_REQUEST, description = "Unknown device or rule, or minutes out of range", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse)
    )
)]
pub async fn create_silence(
    State(state): State<AppState>,
    Identity(caller): Identity,
    JsonBody(request): JsonBody<CreateAlertSilenceRequest>,
) -> Result<(StatusCode, Json<DetailsResponse<AlertSilenceDto>>), HttpError> {
    let new = NewSilence {
        device: request
            .device_id
            .as_deref()
            .map(|id| uuid(id, "deviceId"))
            .transpose()?,
        rule: request.rule,
        minutes: request.minutes,
    };
    let silence = state.alerts.silence(&caller, new).await?;
    Ok((
        StatusCode::CREATED,
        Json(DetailsResponse {
            data: serializer::silence(silence),
        }),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/v1/alert-silences/{silenceId}",
    tag = "alerts",
    params(("silenceId" = String, Path, description = "Silence id")),
    responses(
        (status = NO_CONTENT, description = "The silence ended; alerts still open are sent now"),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such silence", body = ErrorResponse)
    )
)]
pub async fn end_silence(
    State(state): State<AppState>,
    Identity(caller): Identity,
    PathParams(silence_id): PathParams<String>,
) -> Result<StatusCode, HttpError> {
    state
        .alerts
        .end_silence(&caller, parse(&silence_id, "Silence")?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/api/v1/alert-channels/test",
    tag = "alerts",
    responses(
        (status = OK, description = "A test message went to every channel; which ones took it", body = DetailsResponse<Vec<AlertChannelTestDto>>),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse)
    )
)]
pub async fn test_channels(
    State(state): State<AppState>,
    Identity(caller): Identity,
) -> Result<Json<DetailsResponse<Vec<AlertChannelTestDto>>>, HttpError> {
    let results = state.alerts.test(&caller).await?;
    let data = results
        .into_iter()
        .map(|(channel, result)| {
            if let Err(error) = &result {
                let reason = std::error::Error::source(error).map(ToString::to_string);
                tracing::warn!(channel, error = %error, reason, "api.alerts.test.failed");
            }
            AlertChannelTestDto {
                channel: channel.to_owned(),
                sent: result.is_ok(),
            }
        })
        .collect();
    Ok(Json(DetailsResponse { data }))
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Method, Request};
    use headquarter_core::testing::device;
    use headquarter_core::{Clock, Reading, TelemetryRepository};
    use headquarter_protocol::{FieldId, Platform, Value};
    use rsauth::Role;
    use serde_json::json;

    use super::*;
    use crate::helpers::testing::{
        Account, TestResponse, account, administrator, auth, config, send, services, with_services,
    };

    async fn call(
        app: &Router,
        method: Method,
        path: &str,
        account: &Account,
        body: Option<serde_json::Value>,
    ) -> TestResponse {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(AUTHORIZATION, format!("Bearer {}", account.token))
            .header(CONTENT_TYPE, "application/json")
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .expect("request");
        send(app.clone(), request).await
    }

    #[tokio::test]
    async fn an_alert_from_reading_to_acknowledgement() {
        let auth = auth().await;
        let admin = administrator(&auth).await;
        let owner = account(&auth, &admin, "owner", Role::User).await;
        let stranger = account(&auth, &admin, "stranger", Role::User).await;
        let services = services();
        let app = with_services(config(), auth, services.clone());

        let now = services.clock.now();
        let mut nas = device(Platform::Linux);
        nas.owner = Some(owner.id);
        nas.last_seen_at = now;
        nas.owner_policy.fields = [FieldId::Disk].into();
        nas.device_policy.fields = [FieldId::Disk].into();
        services.repository.put(nas.clone());
        services.alert_store.own(nas.id, owner.id);
        let full = Reading {
            field: FieldId::Disk,
            value: Value::Gauges([("/".to_owned(), 91.0)].into()),
            sampled_at: now,
            received_at: now,
        };
        services
            .repository
            .store(&nas, &[full], &[])
            .await
            .expect("stored");
        services.alerts.evaluate().await.expect("evaluated");
        services.alerts.tell("test").await.expect("told");
        assert_eq!(services.phone.take().len(), 1);

        let list = async |account: &Account| {
            call(&app, Method::GET, "/api/v1/alerts?open=true", account, None)
                .await
                .body
        };
        assert_eq!(list(&stranger).await["total"], 0);
        let alert = list(&owner).await["items"][0].clone();
        assert_eq!(alert["rule"], "disk-full");
        assert_eq!(alert["severity"], "critical");
        assert_eq!(alert["summary"], "Disk use of / is 91%, above 85%");
        assert_eq!(alert["deviceName"], nas.name);

        let path = format!(
            "/api/v1/alerts/{}/acknowledge",
            alert["id"].as_str().expect("id")
        );
        let refused = call(&app, Method::POST, &path, &stranger, None).await;
        assert_eq!(refused.status, StatusCode::NOT_FOUND);
        let done = call(&app, Method::POST, &path, &owner, None).await;
        assert_eq!(done.status, StatusCode::OK);
        assert!(done.body["data"]["acknowledgedAt"].is_string());

        let silences = "/api/v1/alert-silences";
        let request = json!({ "deviceId": nas.id, "rule": "disk-full", "minutes": 60 });
        let made = call(&app, Method::POST, silences, &admin, Some(request)).await;
        assert_eq!(made.status, StatusCode::CREATED);
        assert_eq!(list(&admin).await["items"][0]["silenced"], true);
        let path = format!(
            "{silences}/{}",
            made.body["data"]["id"].as_str().expect("id")
        );
        let ended = call(&app, Method::DELETE, &path, &admin, None).await;
        assert_eq!(ended.status, StatusCode::NO_CONTENT);
        let left = call(&app, Method::GET, silences, &admin, None).await;
        assert_eq!(left.body["data"], json!([]));

        let rules = call(&app, Method::GET, "/api/v1/alert-rules", &admin, None).await;
        assert_eq!(rules.body["data"]["channels"], json!(["test"]));
        services.phone.fail(true);
        let path = "/api/v1/alert-channels/test";
        let tested = call(&app, Method::POST, path, &admin, None).await;
        assert_eq!(
            tested.body["data"],
            json!([{ "channel": "test", "sent": false }])
        );
    }
}
