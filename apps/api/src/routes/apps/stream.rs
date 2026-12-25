//! The live stream of an app's container lines (#99): server-sent events for administrators.
//!
//! Agents send their lines about once a minute, each with the time it was written, so a line can
//! arrive after newer ones. The stream reads the last few minutes again every couple of seconds
//! and sends each line it has not sent yet, oldest first. Every read checks the session again and
//! goes through the same checks as `GET /api/v1/apps/{appKey}/logs`, so signing out, a lost role,
//! a sharing change or a reloaded apps file takes effect on the next read, and an error ends the
//! stream.
//!
//! | Event | Data |
//! | --- | --- |
//! | `status` | `{"status": ...}`: first, and whenever it changes |
//! | `line` | One log line, as in the logs route |
//! | `error` | `{"message": ...}`: the last event before the stream ends |

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::Stream;
use futures_util::stream::unfold;
use headquarter_contracts::{ErrorResponse, LogLevel, LogsStatus};
use headquarter_core::{DeviceLogs, DomainError, LogRequest, LogStatus, StoredLine};
use headquarter_middleware::{HttpError, PathParams, QueryParams, Session};
use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;
use utoipa::IntoParams;

use crate::config::AppState;
use crate::routes::logs::{line, status};
use crate::routes::telemetry::serializer::to_level;

/// Live streams open at once on the hub.
pub const STREAMS: usize = 16;

/// How often the stream reads, how far back, and how long one stream stays open; a client opens
/// a new one after that.
const POLL: Duration = Duration::from_secs(2);
const WINDOW: SignedDuration = SignedDuration::from_mins(3);
const AHEAD: SignedDuration = SignedDuration::from_mins(5);
const LIFETIME: Duration = Duration::from_secs(60 * 60);
/// Lines one read returns at most.
const LIMIT: u32 = 1_000;

#[derive(Clone, Debug, Default, Deserialize, IntoParams)]
#[serde(default, rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct StreamQuery {
    /// The lowest level sent; default every level.
    #[param(value_type = Option<LogLevel>)]
    minimum: Option<LogLevel>,
    /// Words or a phrase in the message, case ignored.
    search: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/v1/apps/{appKey}/logs/stream",
    tag = "apps",
    params(("appKey" = String, Path, description = "The app's key in the apps file"), StreamQuery),
    responses(
        (status = OK, description = "Server-sent events: `status` first and on each change, then a `line` for each new line of the containers the app runs in, oldest first; `error` ends the stream. A stream stays open for an hour", content_type = "text/event-stream"),
        (status = UNAUTHORIZED, description = "No session", body = ErrorResponse),
        (status = FORBIDDEN, description = "Not an administrator", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such app the caller may see", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "Too many live streams are open on the hub", body = ErrorResponse)
    )
)]
pub async fn stream_app_logs(
    State(state): State<AppState>,
    session: Session,
    PathParams(key): PathParams<String>,
    QueryParams(query): QueryParams<StreamQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, HttpError> {
    let streams = Arc::clone(&state.streams);
    let mut tail = Tail {
        state,
        session,
        key,
        query,
        seen: HashMap::new(),
        status: None,
        events: VecDeque::new(),
        ends: Instant::now() + LIFETIME,
        ended: false,
        permit: None,
    };
    // The first read answers errors with their HTTP status, and marks the lines already there as
    // sent: the logs route reads those.
    let first = tail.read().await?;
    // Taken only now, so that a request the read refuses holds none of the places.
    tail.permit = Some(streams.try_acquire_owned().map_err(|_| {
        DomainError::business_rule(
            "Too many live log streams are open. Close one and try again.",
            "TOO_MANY_STREAMS",
        )
    })?);
    tail.status(first.status);
    let now = Timestamp::now();
    for line in &first.lines {
        tail.seen.insert(fingerprint(line), line.time);
    }
    tail.prune(now);
    let stream = unfold(tail, |mut tail| async move {
        let event = tail.next().await?;
        Some((Ok(event), tail))
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

struct Tail {
    state: AppState,
    session: Session,
    key: String,
    query: StreamQuery,
    /// Lines sent in the window, by fingerprint, with their time.
    seen: HashMap<u64, Timestamp>,
    status: Option<LogStatus>,
    events: VecDeque<Event>,
    ends: Instant,
    ended: bool,
    /// Held while the stream is open.
    permit: Option<OwnedSemaphorePermit>,
}

impl Tail {
    async fn next(&mut self) -> Option<Event> {
        loop {
            if let Some(event) = self.events.pop_front() {
                return Some(event);
            }
            if self.ended || Instant::now() >= self.ends {
                return None;
            }
            tokio::time::sleep(POLL).await;
            match self.read().await {
                Ok(logs) => self.take(logs),
                Err(error) => {
                    let message = match &error {
                        DomainError::Internal { .. } => {
                            tracing::warn!(app = %self.key, error = %error, "api.apps.stream.failed");
                            "The logs could not be read.".to_owned()
                        }
                        _ => error.to_string(),
                    };
                    self.events
                        .push_back(event("error", &json!({ "message": message })));
                    self.ended = true;
                }
            }
        }
    }

    async fn read(&self) -> Result<DeviceLogs, DomainError> {
        let caller = self.session.caller(&self.state.auth).await?;
        let now = Timestamp::now();
        let request = LogRequest {
            from: Some(now - WINDOW),
            to: Some(now + AHEAD),
            minimum: self.query.minimum.map(to_level),
            source: None,
            search: self.query.search.clone(),
            limit: Some(LIMIT),
        };
        self.state
            .containers
            .logs(&caller, &self.key, request)
            .await
    }

    fn take(&mut self, logs: DeviceLogs) {
        self.status(logs.status);
        for stored in logs.lines.into_iter().rev() {
            let print = fingerprint(&stored);
            if self.seen.insert(print, stored.time).is_none() {
                self.events.push_back(event(
                    "line",
                    &serde_json::to_value(line(stored)).unwrap_or_default(),
                ));
            }
        }
        self.prune(Timestamp::now());
    }

    fn status(&mut self, next: LogStatus) {
        if self.status != Some(next) {
            self.status = Some(next);
            let wire: LogsStatus = status(next);
            self.events
                .push_back(event("status", &json!({ "status": wire })));
        }
    }

    fn prune(&mut self, now: Timestamp) {
        let oldest = now - WINDOW - SignedDuration::from_mins(1);
        self.seen.retain(|_, time| *time >= oldest);
    }
}

fn event(name: &str, data: &serde_json::Value) -> Event {
    Event::default().event(name).data(data.to_string())
}

/// Tells lines apart across reads: two lines alike in every part are one.
fn fingerprint(line: &StoredLine) -> u64 {
    let mut hasher = DefaultHasher::new();
    line.time.hash(&mut hasher);
    line.device.hash(&mut hasher);
    line.source.id().hash(&mut hasher);
    line.name.hash(&mut hasher);
    line.message.hash(&mut hasher);
    hasher.finish()
}
