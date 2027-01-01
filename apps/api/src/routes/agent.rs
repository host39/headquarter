//! The device listener's routes (`/agent/v1`, ADR-008, [`headquarter_protocol::paths`]) and the
//! update endpoint outside the versioned prefix (`/agent/update`, ADR-012).
//!
//! The listener ([`crate::helpers::listener`]) names the device by its client certificate's key;
//! no route reads RSAuth headers or cookies. Enroll is the only route an unknown key may call.
//! Every other route reloads the device, refuses it once rejected or revoked, and records the
//! request as last seen.
//!
//! Every request, the poll included and from known and unknown keys alike, counts against its
//! key's budget before the hub reads the body or the database, and must finish within the poll
//! wait plus [`SLACK`]. Request bodies are limited to 256 KiB as sent and 1 MiB after gzip
//! decompression.

use std::net::IpAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::Request;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderValue, StatusCode, Uri};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use futures_util::{StreamExt, stream};
use headquarter_contracts::ErrorResponse;
use headquarter_core::{
    AgentService, AppService, Device, DeviceService, DomainError, Enroll, LogService,
    ReleaseDownload, ReleaseService, TelemetryService,
};
use headquarter_middleware::{
    HttpError, JsonBody, catch_panics, method_not_allowed, not_found, request_id, request_logger,
};
use headquarter_protocol::firewall_activity::{FirewallActivityReply, MAX_ACTIVITY_REPLY_BYTES};
use headquarter_protocol::firewall_management::{
    MAX_POLICY_PREVIEW_REPLY_BYTES, PolicyPreviewReply,
};
use headquarter_protocol::firewall_policy::{
    FirewallPolicyReply, FirewallPolicyResult, MAX_POLICY_REPLY_BYTES,
};
use headquarter_protocol::limits::{BODY_BYTES, INFLATED_BYTES};
use headquarter_protocol::{
    Capabilities, Download, Enrolled, FirewallStatusReply, KeyHash, LivePoll, LivePollAnswer, Logs,
    PollAnswer, Report, Results, Rotate, Settings, VERSION, VersionMismatch, paths,
};
use tower_http::decompression::RequestDecompressionLayer;
use tower_http::limit::RequestBodyLimitLayer;

use crate::helpers::addresses::Addresses;
use crate::helpers::firewall_reads::{DeviceStamp, ReadKind, ReadOffer, ReadSupport};
use crate::helpers::limits::{Buckets, source};
use crate::helpers::listener::Peer;
use crate::helpers::polls::Polls;

/// Requests a key may send at once, and how often it gets one more: 60 a minute (ADR-008).
const REQUESTS: u32 = 60;
const REQUEST_EVERY: Duration = Duration::from_secs(1);
/// Enroll attempts an address (an IPv6 /64) may make at once, and how often it gets one more.
const ENROLLS: u32 = 10;
const ENROLL_EVERY: Duration = Duration::from_secs(6);
/// Time a request may take beyond the poll wait, body included; a slower one gets 408.
#[cfg(not(test))]
const SLACK: Duration = Duration::from_secs(30);
#[cfg(test)]
const SLACK: Duration = Duration::from_secs(2);

#[derive(Clone)]
pub struct AgentState {
    agent: AgentService,
    devices: DeviceService,
    telemetry: TelemetryService,
    releases: ReleaseService,
    logs: LogService,
    /// Which app each container's log lines belong to (#99).
    apps: AppService,
    polls: Arc<Polls>,
    requests: Arc<Buckets<KeyHash>>,
    enrollments: Arc<Buckets<IpAddr>>,
    deadline: Duration,
    addresses: Arc<Addresses>,
}

impl AgentState {
    pub fn new(
        agent: AgentService,
        devices: DeviceService,
        telemetry: TelemetryService,
        releases: ReleaseService,
        logs: LogService,
        apps: AppService,
        polls: Arc<Polls>,
    ) -> Self {
        // Online means a request within twice the wait plus 15 seconds (ADR-008).
        let online = Duration::from_secs(2 * u64::from(agent.wait()) + 15);
        let deadline = Duration::from_secs(u64::from(agent.wait())) + SLACK;
        Self {
            agent,
            devices,
            telemetry,
            releases,
            logs,
            apps,
            polls,
            requests: Arc::new(Buckets::new(REQUESTS, REQUEST_EVERY)),
            enrollments: Arc::new(Buckets::new(ENROLLS, ENROLL_EVERY)),
            addresses: Arc::new(Addresses::new(online)),
            deadline,
        }
    }
}

pub fn router(state: AgentState) -> Router {
    // `layer` wraps everything added before it, so the last layer is the outermost.
    Router::new()
        .route(paths::ENROLL, post(enroll))
        .route(paths::POLL, post(poll))
        .route(paths::FIREWALL_STATUS, post(firewall_status_reply))
        .route(
            paths::FIREWALL_POLICY,
            post(firewall_policy_reply).layer(DefaultBodyLimit::max(MAX_POLICY_REPLY_BYTES)),
        )
        .route(
            paths::FIREWALL_POLICY_PREVIEW_REPLY,
            post(firewall_preview_reply)
                .layer(DefaultBodyLimit::max(MAX_POLICY_PREVIEW_REPLY_BYTES)),
        )
        .route(
            paths::FIREWALL_ACTIVITY_REPLY,
            post(firewall_activity_reply).layer(DefaultBodyLimit::max(MAX_ACTIVITY_REPLY_BYTES)),
        )
        .route(paths::SETTINGS, post(settings))
        .route(paths::CAPABILITIES, post(capabilities))
        .route(paths::REPORTS, post(reports))
        .route(paths::LOGS, post(logs))
        .route(paths::RESULTS, post(results))
        .route(paths::ROTATE, post(rotate))
        .route(paths::UPDATE, post(update))
        .method_not_allowed_fallback(method_not_allowed)
        .fallback(fallback)
        .layer(DefaultBodyLimit::max(INFLATED_BYTES))
        .layer(RequestDecompressionLayer::new())
        .layer(RequestBodyLimitLayer::new(BODY_BYTES))
        .layer(from_fn_with_state(state.clone(), budget))
        .layer(catch_panics())
        .layer(from_fn(request_logger))
        .layer(from_fn(request_id))
        .with_state(state)
}

/// Why a device request was refused: an error response, or the request budget is spent.
pub enum Refusal {
    Http(HttpError),
    Busy(Duration),
}

impl From<DomainError> for Refusal {
    fn from(error: DomainError) -> Self {
        Self::Http(error.into())
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Self::Http(error) => error.into_response(),
            Self::Busy(wait) => {
                let mut response = status(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many requests. Try again later.",
                    "RATE_LIMITED",
                )
                .into_response();
                let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
                response
                    .headers_mut()
                    .insert(RETRY_AFTER, HeaderValue::from(seconds.max(1)));
                response
            }
        }
    }
}

type Answer<T> = Result<T, Refusal>;

/// Counts the request against its key's budget, then gives it until the deadline.
async fn budget(
    State(state): State<AgentState>,
    Extension(peer): Extension<Peer>,
    request: Request,
    next: Next,
) -> Response {
    if let Err(wait) = state.requests.take(peer.key, Instant::now()) {
        return Refusal::Busy(wait).into_response();
    }
    match tokio::time::timeout(state.deadline, next.run(request)).await {
        Ok(response) => response,
        Err(_) => status(
            StatusCode::REQUEST_TIMEOUT,
            "The request took too long.",
            "REQUEST_TIMEOUT",
        )
        .into_response(),
    }
}

fn status(status: StatusCode, message: &str, code: &str) -> HttpError {
    HttpError::Status {
        status,
        body: Box::new(ErrorResponse::new(message, code)),
    }
}

async fn enroll(
    State(state): State<AgentState>,
    Extension(peer): Extension<Peer>,
    JsonBody(message): JsonBody<headquarter_protocol::Enroll>,
) -> Answer<Json<Enrolled>> {
    state
        .enrollments
        .take(source(peer.address), Instant::now())
        .map_err(Refusal::Busy)?;
    let enrolled = state
        .devices
        .enroll(Enroll {
            message,
            key: peer.key,
            address: Some(peer.address.to_string()),
        })
        .await;
    let device = enrolled.inspect_err(|_| peer.place.refuse_stranger())?;
    peer.place.enrolled(peer.key);
    tracing::info!(device = %device.id, address = %peer.address, "api.agent.enrolled");
    Ok(Json(state.agent.enrolled(&device)?))
}

/// The long poll: answers at once when the agent's settings are behind or a key rotation is due,
/// otherwise when the wait ends (the hub's, or the agent's own when shorter), an administrator
/// changes the device (a revoked device gets 403), or a newer poll arrives.
async fn poll(
    State(state): State<AgentState>,
    Extension(peer): Extension<Peer>,
    JsonBody(LivePoll {
        poll: message,
        firewall_status,
        firewall_status_conditional,
        firewall_policy,
        firewall_policy_conditional,
        firewall_policy_destinations,
        firewall_policy_preview,
        firewall_activity,
        firewall_activity_repeat,
    }): JsonBody<LivePoll>,
) -> Answer<PollReply> {
    message
        .validate()
        .map_err(|error| DomainError::validation(error.to_string()))?;
    let mut device = authenticate(&state, &peer, Some(message.settings)).await?;
    let hold = state.polls.hold_on(device.id, &peer.connection);
    let mut woken = pin!(hold.notify.notified());
    woken.as_mut().enable();
    let stamp = DeviceStamp::eligible(&device);
    let status = ReadSupport::from_poll(firewall_status, firewall_status_conditional);
    state
        .polls
        .firewall
        .observe_status(device.id, &peer.connection, status, stamp);
    let activity = ReadSupport::from_poll(firewall_activity, firewall_activity_repeat);
    state
        .polls
        .firewall
        .observe_activity(device.id, &peer.connection, activity, stamp);
    let policy = if firewall_policy && firewall_policy_conditional && firewall_policy_destinations {
        ReadSupport::FullPolicy
    } else {
        ReadSupport::from_poll(firewall_policy, firewall_policy_conditional)
    };
    state
        .polls
        .firewall
        .observe_policy(device.id, &peer.connection, policy, stamp);
    state.polls.firewall.observe_preview(
        device.id,
        &peer.connection,
        firewall_policy_preview,
        stamp,
    );
    let (answer, ready) = state.agent.answer(&device, message.settings).await?;
    if ready {
        return Ok(poll_reply(answer, None));
    }
    // The agent may ask for a shorter wait when its next report is due first. A phone gets no
    // wait at all (ADR-013).
    let hub = device.wait(state.agent.wait());
    let wait = message.wait.map_or(hub, |wait| wait.min(hub));
    let wait = Duration::from_secs(u64::from(wait));
    let mut firewall = if wait.is_zero() {
        None
    } else {
        stamp.and_then(|stamp| {
            state.polls.hold_firewall(
                &hold,
                peer.connection.clone(),
                stamp,
                status,
                policy,
                (activity, firewall_policy_preview),
            )
        })
    };
    let offer = tokio::select! {
        () = woken => None,
        () = tokio::time::sleep(wait) => return Ok(poll_reply(answer, None)),
        offer = async {
            match firewall.as_mut() {
                Some(held) => (&mut held.offer).await.ok(),
                None => std::future::pending().await,
            }
        } => offer,
    };
    if offer.is_none() {
        drop(firewall.take());
    }
    if !state.polls.current(&hold) {
        // A newer poll took over.
        return Ok(poll_reply(answer, None));
    }
    let offer = if let Some(offer) = offer {
        state
            .polls
            .firewall
            .approve_dispatch(device.id, &peer.connection, offer.read.nonce)
            .await
            .then_some(offer)
    } else {
        None
    };
    if !state.polls.current(&hold) {
        return Ok(poll_reply(answer, None));
    }
    device = state.agent.reload(device.id, peer.key).await?;
    let (answer, ready) = state.agent.answer(&device, message.settings).await?;
    let offer = if !ready
        && state.polls.current(&hold)
        && let Some(offer) = offer
        && let Some(stamp) = DeviceStamp::eligible(&device)
    {
        state
            .polls
            .firewall
            .for_dispatch(device.id, &peer.connection, stamp, offer.read.nonce)
    } else {
        None
    };
    Ok(poll_reply(answer, offer))
}

type PollReply = (
    [(axum::http::HeaderName, &'static str); 1],
    Json<LivePollAnswer>,
);

fn poll_reply(answer: PollAnswer, offer: Option<ReadOffer>) -> PollReply {
    let mut reply = LivePollAnswer {
        answer,
        firewall_status: None,
        firewall_status_conditional: None,
        firewall_policy: None,
        firewall_policy_conditional: None,
        firewall_policy_preview: None,
        firewall_activity: None,
    };
    if let Some(offer) = offer {
        match offer.kind {
            ReadKind::Status => {
                reply.firewall_status = Some(offer.read);
                reply.firewall_status_conditional = offer.status_conditional;
            }
            ReadKind::Policy => {
                reply.firewall_policy = Some(offer.read);
                reply.firewall_policy_conditional = offer.policy_conditional;
            }
            ReadKind::PolicyPreview => {
                reply.firewall_policy_preview = offer.preview.map(|value| *value);
            }
            ReadKind::Activity => {
                reply.firewall_activity = offer.activity.map(|value| *value);
            }
        }
    }
    ([(CACHE_CONTROL, "no-store")], Json(reply))
}

async fn firewall_status_reply(
    State(state): State<AgentState>,
    Extension(peer): Extension<Peer>,
    JsonBody(reply): JsonBody<FirewallStatusReply>,
) -> Answer<StatusCode> {
    if let Some(id) =
        state
            .polls
            .firewall
            .callback_device(&peer.connection, reply.nonce, ReadKind::Status)
        && let Ok(device) = state.agent.reload(id, peer.key).await
        && let Some(stamp) = DeviceStamp::eligible(&device)
    {
        state
            .polls
            .firewall
            .complete(device.id, &peer.connection, stamp, reply);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn firewall_policy_reply(
    State(state): State<AgentState>,
    Extension(peer): Extension<Peer>,
    body: axum::body::Bytes,
) -> Answer<StatusCode> {
    if body.len() <= MAX_POLICY_REPLY_BYTES
        && let Ok(mut reply) = serde_json::from_slice::<FirewallPolicyReply>(&body)
        && let Some(id) =
            state
                .polls
                .firewall
                .callback_device(&peer.connection, reply.nonce, ReadKind::Policy)
        && let Ok(device) = state.agent.reload(id, peer.key).await
        && let Some(stamp) = DeviceStamp::eligible(&device)
        && device.owner.is_some()
        && !matches!(&reply.result, FirewallPolicyResult::Available(snapshot) if snapshot.validate().is_err())
    {
        if !serde_json::to_vec(&reply).is_ok_and(|encoded| encoded.len() <= MAX_POLICY_REPLY_BYTES)
        {
            reply.result = FirewallPolicyResult::Oversized;
            reply.proof = None;
        }
        state
            .polls
            .firewall
            .complete_policy(device.id, &peer.connection, stamp, reply);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn firewall_preview_reply(
    State(state): State<AgentState>,
    Extension(peer): Extension<Peer>,
    body: axum::body::Bytes,
) -> Answer<StatusCode> {
    if body.len() <= MAX_POLICY_PREVIEW_REPLY_BYTES
        && let Ok(reply) = serde_json::from_slice::<PolicyPreviewReply>(&body)
        && let Some(id) = state.polls.firewall.callback_device(
            &peer.connection,
            reply.nonce,
            ReadKind::PolicyPreview,
        )
        && let Ok(device) = state.agent.reload(id, peer.key).await
        && let Some(stamp) = DeviceStamp::eligible(&device)
    {
        state
            .polls
            .firewall
            .complete_preview(id, &peer.connection, stamp, reply);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn firewall_activity_reply(
    State(state): State<AgentState>,
    Extension(peer): Extension<Peer>,
    body: axum::body::Bytes,
) -> Answer<StatusCode> {
    if let Ok(reply) = FirewallActivityReply::from_wire(&body)
        && let Some(id) =
            state
                .polls
                .firewall
                .callback_device(&peer.connection, reply.nonce, ReadKind::Activity)
        && let Ok(device) = state.agent.reload(id, peer.key).await
        && let Some(stamp) = DeviceStamp::eligible(&device)
        && device.owner.is_some()
    {
        state
            .polls
            .firewall
            .complete_activity(device.id, &peer.connection, stamp, reply);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn settings(
    State(state): State<AgentState>,
    Extension(peer): Extension<Peer>,
) -> Answer<Json<Settings>> {
    let device = authenticate(&state, &peer, None).await?;
    Ok(Json(state.agent.settings(&device)))
}

async fn capabilities(
    State(state): State<AgentState>,
    Extension(peer): Extension<Peer>,
    JsonBody(message): JsonBody<Capabilities>,
) -> Answer<StatusCode> {
    let device = authenticate(&state, &peer, None).await?;
    state.agent.capabilities(device, message).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Checks a report against the catalog and the policies, and stores what the owner shares.
async fn reports(
    State(state): State<AgentState>,
    Extension(peer): Extension<Peer>,
    JsonBody(report): JsonBody<Report>,
) -> Answer<StatusCode> {
    let device = authenticate(&state, &peer, None).await?;
    let sent = report.sent;
    let samples = state.agent.report(&device, report)?;
    let id = device.id;
    let counts = state.telemetry.ingest(device, samples, sent).await?;
    tracing::debug!(
        device = %id,
        readings = counts.readings,
        points = counts.points,
        "api.agent.report.stored"
    );
    if counts.future + counts.late > 0 {
        tracing::warn!(
            device = %id,
            future = counts.future,
            late = counts.late,
            "api.agent.report.dropped"
        );
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Stores a batch of log lines within both policies (#36). Without a log store the lines are
/// dropped: the agent was asked for no source, so only a batch sent before the change gets here.
async fn logs(
    State(state): State<AgentState>,
    Extension(peer): Extension<Peer>,
    JsonBody(message): JsonBody<Logs>,
) -> Answer<StatusCode> {
    let device = authenticate(&state, &peer, None).await?;
    let dropped = message.dropped;
    let counts = state
        .logs
        .ingest(&device, message, &state.apps.tags())
        .await?;
    tracing::debug!(
        device = %device.id,
        stored = counts.stored,
        unshared = counts.unshared,
        "api.agent.logs.stored"
    );
    if counts.out_of_range > 0 || counts.rejected > 0 || dropped > 0 {
        tracing::warn!(
            device = %device.id,
            out_of_range = counts.out_of_range,
            rejected = counts.rejected,
            dropped_on_device = dropped,
            "api.agent.logs.dropped"
        );
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Records command results. A result for a command the device was not sent, or one that already
/// ended, is skipped and logged.
async fn results(
    State(state): State<AgentState>,
    Extension(peer): Extension<Peer>,
    JsonBody(results): JsonBody<Results>,
) -> Answer<StatusCode> {
    let device = authenticate(&state, &peer, None).await?;
    let skipped = state.agent.results(&device, results).await?;
    if skipped > 0 {
        tracing::warn!(device = %device.id, skipped, "api.agent.results.skipped");
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate(
    State(state): State<AgentState>,
    Extension(peer): Extension<Peer>,
    JsonBody(message): JsonBody<Rotate>,
) -> Answer<StatusCode> {
    let device = authenticate(&state, &peer, None).await?;
    state.agent.rotate(device, message).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// One file of a release the hub holds, for an active device: the agent verifies it against the
/// signed manifest, so the hub serves it as stored.
async fn update(
    State(state): State<AgentState>,
    Extension(peer): Extension<Peer>,
    JsonBody(message): JsonBody<Download>,
) -> Answer<Response> {
    message
        .validate()
        .map_err(|error| DomainError::validation(error.to_string()))?;
    let device = authenticate(&state, &peer, None).await?;
    let download = state.releases.download(&device, &message).await?;
    let response = release_response(download).await?;
    tracing::info!(
        device = %device.id,
        version = message.version,
        file = message.file,
        "api.agent.update.download"
    );
    Ok(response)
}

async fn release_response(download: ReleaseDownload) -> Result<Response, DomainError> {
    let (size, body) = match download {
        ReleaseDownload::Inline(bytes) => (bytes.len(), Body::from(bytes)),
        ReleaseDownload::Artifact(mut reader) => {
            let size = reader.size();
            // Report initial storage errors before sending 200. Subsequent reads happen
            // only as the HTTP body is polled, and a failed read aborts the response.
            let first = stream::iter(reader.next_chunk().await?.map(Ok));
            let rest = stream::try_unfold(reader, |mut reader| async move {
                reader
                    .next_chunk()
                    .await
                    .map(|chunk| chunk.map(|bytes| (bytes, reader)))
            });
            (size, Body::from_stream(first.chain(rest)))
        }
    };
    let headers = [
        (
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        ),
        (CONTENT_LENGTH, HeaderValue::from(size)),
    ];
    Ok((headers, body).into_response())
}

/// Another protocol version gets 426 with the one the hub speaks; anything else is not found.
async fn fallback(uri: Uri) -> Response {
    let version = uri
        .path()
        .strip_prefix("/agent/v")
        .and_then(|rest| rest.split('/').next())
        .and_then(|version| version.parse::<u32>().ok());
    match version {
        Some(version) if version != VERSION => (
            StatusCode::UPGRADE_REQUIRED,
            Json(VersionMismatch { version: VERSION }),
        )
            .into_response(),
        _ => not_found().await,
    }
}

/// The device of a known key; 401 for a key no device holds.
async fn authenticate(state: &AgentState, peer: &Peer, settings: Option<u64>) -> Answer<Device> {
    let known = state
        .agent
        .authenticate(peer.key, Some(peer.address.to_string()), settings)
        .await
        .inspect_err(|_| peer.place.refuse())?;
    let device = known.ok_or_else(|| {
        peer.place.refuse();
        Refusal::Http(status(
            StatusCode::UNAUTHORIZED,
            "This device is not enrolled.",
            "UNAUTHORIZED",
        ))
    })?;
    peer.place.enrolled(peer.key);
    if let Some(previous) = state
        .addresses
        .record(peer.key, peer.address, Instant::now())
    {
        let (previous, current) = (previous.to_string(), peer.address.to_string());
        tracing::warn!(device = %device.id, previous, current, "api.agent.key-conflict");
        if let Err(error) = state
            .agent
            .conflict(device.clone(), [&previous, &current])
            .await
        {
            tracing::warn!(device = %device.id, error = %error, "api.agent.key-conflict.failed");
        }
    }
    Ok(device)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::time::Duration;

    use axum::body::Bytes;
    use axum::http::header::{CONNECTION, CONTENT_ENCODING, CONTENT_TYPE, HOST, RETRY_AFTER};
    use axum::http::{HeaderMap, Request, StatusCode};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use headquarter_core::testing::{
        FixedClock, MemoryAccounts, MemoryApps, MemoryDevices, MemoryLogs,
    };
    use headquarter_core::{
        AgentService, AppService, Caller, DeviceService, HubKeys, Level, LogConfig, LogService,
        NewToken, TelemetryService,
    };
    use headquarter_protocol::{FieldId, KeyHash, Keys, Platform, Token, paths};
    use http_body_util::{BodyExt, Full};
    use hyper::client::conn::http1::SendRequest;
    use hyper_util::rt::TokioIo;
    use ring::rand::SystemRandom;
    use ring::signature::Ed25519KeyPair;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{CryptoProvider, verify_tls13_signature};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
    use serde_json::{Value, json};
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;
    use uuid::Uuid;

    use super::*;
    use crate::create_device_app;
    use crate::helpers::certificate::{pin, self_signed};
    use crate::helpers::hub_keys::HubKeyFiles;
    use crate::helpers::limits::Network;
    use crate::helpers::listener::{self, DeviceLimits};

    fn provider() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    /// The hub with its device listener on a free loopback port and in-memory services.
    struct Hub {
        address: SocketAddr,
        preface: Vec<u8>,
        keys: Arc<HubKeyFiles>,
        devices: DeviceService,
        repository: Arc<MemoryDevices>,
        log_store: Arc<MemoryLogs>,
        polls: Arc<Polls>,
        clock: Arc<FixedClock>,
        admin: Caller,
        directory: PathBuf,
    }

    impl Drop for Hub {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    async fn start(networks: &str) -> Hub {
        start_with(networks, DeviceLimits::default()).await
    }

    async fn start_with(networks: &str, limits: DeviceLimits) -> Hub {
        start_listener(networks, "", limits).await
    }

    async fn start_listener(networks: &str, proxies: &str, limits: DeviceLimits) -> Hub {
        let directory = std::env::temp_dir().join(format!("headquarter-hub-{}", Uuid::now_v7()));
        let keys = Arc::new(
            HubKeyFiles::open(&directory.join("device.der"), provider()).expect("hub key"),
        );
        let repository = Arc::new(MemoryDevices::default());
        let clock = Arc::new(FixedClock::new());
        let devices = DeviceService::new(
            repository.clone(),
            Arc::new(MemoryAccounts::default()),
            clock.clone(),
            keys.clone(),
        );
        // A one second wait keeps idle polls short.
        let agent = AgentService::new(
            repository.clone(),
            Arc::new(MemoryAccounts::default()),
            clock.clone(),
            keys.clone(),
            1,
        );
        let telemetry =
            TelemetryService::new(repository.clone(), repository.clone(), clock.clone(), 1);
        let releases = ReleaseService::new(repository.clone(), clock.clone(), Keys::builtin());
        let log_store = Arc::new(MemoryLogs::default());
        let logs = LogService::new(
            repository.clone(),
            repository.clone(),
            Some(log_store.clone()),
            clock.clone(),
            LogConfig::default(),
        );
        let agent = agent.with_logs(true);
        let polls = Arc::new(Polls::with_clock(clock.clone()));
        let app = create_device_app(
            agent,
            devices.clone(),
            telemetry,
            releases,
            logs,
            AppService::new(
                Arc::new(MemoryApps::default()),
                Arc::new(FixedClock::new()),
                None,
            ),
            polls.clone(),
        );
        let tls = Arc::new(listener::tls(provider(), keys.clone()).expect("tls"));
        let socket = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = socket.local_addr().expect("address");
        let networks = Network::list(networks).expect("networks");
        tokio::spawn(listener::serve(
            socket,
            tls,
            Arc::from(networks),
            Arc::from(Network::list(proxies).expect("proxies")),
            limits,
            app,
            polls.firewall.clone(),
        ));
        Hub {
            address,
            preface: Vec::new(),
            keys,
            devices,
            repository,
            log_store,
            polls,
            clock,
            admin: Caller::Account {
                id: Uuid::now_v7(),
                level: Level::Administrator,
            },
            directory,
        }
    }

    impl Hub {
        async fn token(&self) -> Token {
            let input = NewToken {
                name: Some("Router".to_owned()),
                platform: Some(Platform::OpenWrt),
                ..NewToken::default()
            };
            self.devices
                .create_token(&self.admin, input)
                .await
                .expect("token")
                .0
        }

        fn pin(&self) -> KeyHash {
            self.keys.pins().current
        }
    }

    /// An agent's key and certificate.
    struct Identity {
        document: Vec<u8>,
        certificate: CertificateDer<'static>,
    }

    impl Identity {
        fn new() -> Self {
            let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .expect("key")
                .as_ref()
                .to_vec();
            let pair = Ed25519KeyPair::from_pkcs8(&document).expect("parse");
            Self {
                certificate: self_signed(&pair, "agent"),
                document,
            }
        }

        fn key(&self) -> KeyHash {
            pin(&self.certificate).expect("Ed25519")
        }
    }

    /// Accepts the hub only by its pin, as the agent does.
    #[derive(Debug)]
    struct Pinned(KeyHash);

    impl ServerCertVerifier for Pinned {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            if pin(end_entity) == Some(self.0) {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General("pin mismatch".to_owned()))
            }
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _certificate: &CertificateDer<'_>,
            _signature: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("TLS 1.3 only".to_owned()))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            certificate: &CertificateDer<'_>,
            signature: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(
                message,
                certificate,
                signature,
                &provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
    }

    struct Response {
        status: StatusCode,
        headers: HeaderMap,
        body: Value,
    }

    /// A TLS connection to the device listener, with `identity` as the client certificate.
    async fn tls(
        hub: &Hub,
        identity: Option<&Identity>,
        pin: KeyHash,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let builder = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned(pin)));
        let config = match identity {
            Some(identity) => builder
                .with_client_auth_cert(
                    vec![identity.certificate.clone()],
                    PrivateKeyDer::Pkcs8(identity.document.clone().into()),
                )
                .expect("client certificate"),
            None => builder.with_no_client_auth(),
        };
        let mut stream = TcpStream::connect(hub.address).await?;
        if !hub.preface.is_empty() {
            use tokio::io::AsyncWriteExt;

            stream.write_all(&hub.preface).await?;
        }
        let name = ServerName::try_from("headquarter").expect("name");
        TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await
    }

    /// One keep-alive connection to the device listener.
    struct Agent(SendRequest<Full<Bytes>>);

    impl Agent {
        async fn connect(
            hub: &Hub,
            identity: Option<&Identity>,
            pin: KeyHash,
        ) -> std::io::Result<Self> {
            let tls = tls(hub, identity, pin).await?;
            let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .map_err(std::io::Error::other)?;
            tokio::spawn(connection);
            Ok(Self(sender))
        }
        async fn send(&mut self, request: Request<Full<Bytes>>) -> Result<Response, hyper::Error> {
            let response = self.0.send_request(request).await?;
            let status = response.status();
            let headers = response.headers().clone();
            let bytes = response.into_body().collect().await?.to_bytes();
            Ok(Response {
                status,
                headers,
                body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            })
        }

        async fn post(&mut self, path: &str, body: &Value) -> Response {
            self.send(json_request(path, body.to_string().into_bytes(), false))
                .await
                .expect("response")
        }
    }

    fn json_request(path: &str, body: Vec<u8>, gzip: bool) -> Request<Full<Bytes>> {
        let mut request = Request::post(path)
            .header(HOST, "headquarter")
            .header(CONTENT_TYPE, "application/json");
        if gzip {
            request = request.header(CONTENT_ENCODING, "gzip");
        }
        request.body(Full::new(Bytes::from(body))).expect("request")
    }

    struct LiveFirewallTest {
        hub: Hub,
        identity: Identity,
        auth: headquarter_middleware::RsAuth,
        admin: crate::helpers::testing::Account,
        app: Router,
        id: Uuid,
        settings: u64,
        kind: ReadKind,
    }

    impl LiveFirewallTest {
        async fn start(kind: ReadKind) -> (Self, Agent) {
            Self::start_with_config(kind, crate::helpers::testing::config()).await
        }

        async fn start_with_config(kind: ReadKind, config: crate::AppConfig) -> (Self, Agent) {
            use crate::helpers::testing;

            let auth = testing::auth().await;
            let admin = testing::administrator(&auth).await;
            let hub = start(Network::PRIVATE).await;
            let identity = Identity::new();
            let mut agent = Agent::connect(&hub, Some(&identity), hub.pin())
                .await
                .unwrap();
            let token = hub
                .devices
                .create_token(
                    &hub.admin,
                    NewToken {
                        name: Some("Test server".to_owned()),
                        platform: Some(Platform::Linux),
                        owner: Some(admin.id),
                        ..NewToken::default()
                    },
                )
                .await
                .unwrap()
                .0;
            let mut input = enroll(&token);
            input["platform"] = json!("linux");
            input["supported"] = json!([]);
            input["policy"]["capabilities"] = json!([]);
            input["policy"]["fields"] = json!(["health.cpu"]);
            let enrolled = agent.post(paths::ENROLL, &input).await;
            assert_eq!(enrolled.status, StatusCode::OK);
            let id = device_id(&enrolled);
            hub.devices.approve(&hub.admin, id).await.unwrap();
            let settings = hub.devices.get(&hub.admin, id).await.unwrap().settings;
            let first = agent
                .post(
                    paths::POLL,
                    &json!({"settings": settings, "wait":0, "sent":1}),
                )
                .await;
            assert_eq!(first.body["state"], "active");
            let mut services = testing::services();
            services.devices = hub.devices.clone();
            services.telemetry = TelemetryService::new(
                hub.repository.clone(),
                hub.repository.clone(),
                hub.clock.clone(),
                1,
            );
            let app =
                testing::with_services_and_polls(config, auth.clone(), services, hub.polls.clone());
            (
                Self {
                    hub,
                    identity,
                    auth,
                    admin,
                    app,
                    id,
                    settings,
                    kind,
                },
                agent,
            )
        }

        fn browser_request(&self, token: &str) -> Request<axum::body::Body> {
            self.browser_request_for(self.kind, token)
        }

        fn browser_request_for(&self, kind: ReadKind, token: &str) -> Request<axum::body::Body> {
            let route = match kind {
                ReadKind::Status => "status",
                ReadKind::Policy => "policy",
                ReadKind::Activity | ReadKind::PolicyPreview => {
                    unreachable!("This operation uses its own request body")
                }
            };
            Request::post(format!("/api/v1/devices/{}/firewall/{route}", self.id))
                .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap()
        }

        async fn request(
            &self,
            mut agent: Agent,
        ) -> (
            Agent,
            Value,
            tokio::task::JoinHandle<crate::helpers::testing::TestResponse>,
        ) {
            let settings = self.settings;
            let policy = self.kind == ReadKind::Policy;
            let waiting = tokio::spawn(async move {
                let reply = agent.post(paths::POLL, &json!({"settings":settings,"firewall_status":!policy,"firewall_policy":policy,"sent":2})).await;
                (agent, reply)
            });
            tokio::time::timeout(Duration::from_secs(1), async {
                while !self.hub.polls.firewall.is_held(self.id) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("idle poll registered");
            let result = tokio::spawn(crate::helpers::testing::send(
                self.app.clone(),
                self.browser_request(&self.admin.token),
            ));
            let (agent, offered) = waiting.await.unwrap();
            assert_eq!(offered.body["commands"], json!([]));
            assert_eq!(offered.headers[CACHE_CONTROL], "no-store");
            let offer_key = if policy {
                "firewall_policy"
            } else {
                "firewall_status"
            };
            let nonce = offered.body[offer_key]["nonce"].clone();
            assert!(nonce.is_string());
            (agent, nonce, result)
        }

        async fn conditional_request(
            &self,
            agent: Agent,
            token: &str,
            refresh: bool,
            with_destinations: bool,
        ) -> (
            Agent,
            Value,
            tokio::task::JoinHandle<crate::helpers::testing::TestResponse>,
        ) {
            self.conditional_request_with_bindings(agent, token, refresh, with_destinations, false)
                .await
        }

        async fn conditional_request_with_bindings(
            &self,
            mut agent: Agent,
            token: &str,
            refresh: bool,
            with_destinations: bool,
            container_bindings: bool,
        ) -> (
            Agent,
            Value,
            tokio::task::JoinHandle<crate::helpers::testing::TestResponse>,
        ) {
            let settings = self.settings;
            let policy = self.kind == ReadKind::Policy;
            let waiting = tokio::spawn(async move {
                let poll = agent
                    .post(
                        paths::POLL,
                        &json!({"settings":settings,
                            "firewall_policy":policy,"firewall_policy_conditional":policy,"firewall_policy_destinations":policy,
                            "firewall_status":!policy,"firewall_status_conditional":!policy,"sent":2}),
                    )
                    .await;
                (agent, poll)
            });
            tokio::time::timeout(Duration::from_secs(1), async {
                while !self.hub.polls.firewall.is_held(self.id) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            let mut request = self.browser_request(token);
            if policy {
                *request.uri_mut() = format!(
                    "{}?refresh={refresh}&withDestinations={with_destinations}&containerBindings={container_bindings}",
                    request.uri()
                )
                .parse()
                .unwrap();
            } else if refresh {
                *request.uri_mut() = format!("{}?refresh=true", request.uri()).parse().unwrap();
            }
            let result = tokio::spawn(crate::helpers::testing::send(self.app.clone(), request));
            let (agent, offer) = waiting.await.unwrap();
            (agent, offer.body, result)
        }

        fn activity_request(&self, input: Value) -> Request<axum::body::Body> {
            Request::post(format!("/api/v1/devices/{}/firewall/activity", self.id))
                .header(
                    axum::http::header::AUTHORIZATION,
                    format!("Bearer {}", self.admin.token),
                )
                .header(CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(input.to_string()))
                .unwrap()
        }

        async fn activity_offer(
            &self,
            mut agent: Agent,
            input: Value,
            replay: bool,
        ) -> (
            Agent,
            Value,
            tokio::task::JoinHandle<crate::helpers::testing::TestResponse>,
        ) {
            let settings = self.settings;
            let waiting = tokio::spawn(async move {
                let answer = agent
                    .post(
                        paths::POLL,
                        &json!({
                            "settings":settings,"firewall_activity":true,"firewall_policy":true,
                            "firewall_activity_repeat":replay,"sent":2
                        }),
                    )
                    .await;
                (agent, answer)
            });
            tokio::time::timeout(Duration::from_secs(1), async {
                while !self.hub.polls.firewall.is_held(self.id) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            let browser = tokio::spawn(crate::helpers::testing::send(
                self.app.clone(),
                self.activity_request(input),
            ));
            let (agent, offered) = waiting.await.unwrap();
            assert_eq!(offered.headers[CACHE_CONTROL], "no-store");
            assert!(offered.body.get("firewall_policy").is_none());
            assert!(offered.body.get("firewall_status").is_none());
            (agent, offered.body["firewall_activity"].clone(), browser)
        }

        fn callback(&self) -> &'static str {
            match self.kind {
                ReadKind::Status => paths::FIREWALL_STATUS,
                ReadKind::Policy => paths::FIREWALL_POLICY,
                ReadKind::Activity => paths::FIREWALL_ACTIVITY_REPLY,
                ReadKind::PolicyPreview => paths::FIREWALL_POLICY_PREVIEW_REPLY,
            }
        }

        fn reply(&self, nonce: Value) -> Value {
            let payload = match self.kind {
                ReadKind::Policy => json!({"state":"available", "snapshot":{
                    "revisions": {"rules_revision":"r:1", "status_revision":"e:status:1:false", "inventory_revision":null},
                    "policy_version":2, "saved_policy_version":1,
                    "rules":[{"target":{"kind":"container","id":"local-id"},"saved_mode":"allow","effective_mode":null,"coverage":"offline","pending":false}],
                    "workloads":[]
                }}),
                ReadKind::Status => {
                    json!({"state":"available", "status":{"on":true,"enforcing":false,"status_revision":"e:status:1:false"}})
                }
                ReadKind::Activity | ReadKind::PolicyPreview => {
                    unreachable!("This operation uses its own reply envelope")
                }
            };
            json!({"nonce":nonce, "result":payload, "sent":4})
        }

        async fn successful_read(&self, agent: Agent) -> Agent {
            let (mut agent, nonce, result) = self.request(agent).await;
            let last_seen = self
                .hub
                .devices
                .get(&self.hub.admin, self.id)
                .await
                .unwrap()
                .last_seen_at;
            self.hub.clock.advance(jiff::SignedDuration::from_secs(1));
            let mut wrong_socket = Agent::connect(&self.hub, Some(&self.identity), self.hub.pin())
                .await
                .unwrap();
            let wrong = json!({"nonce":nonce,"result":{"state":"denied"},"sent":3});
            assert_eq!(
                wrong_socket.post(self.callback(), &wrong).await.status,
                StatusCode::NO_CONTENT
            );
            if self.kind == ReadKind::Policy {
                assert_eq!(
                    agent.post(paths::FIREWALL_STATUS, &wrong).await.status,
                    StatusCode::NO_CONTENT
                );
            }
            let reply = self.reply(nonce);
            assert_eq!(
                agent.post(self.callback(), &reply).await.status,
                StatusCode::NO_CONTENT
            );
            assert_eq!(
                self.hub
                    .devices
                    .get(&self.hub.admin, self.id)
                    .await
                    .unwrap()
                    .last_seen_at,
                last_seen
            );
            let available = result.await.unwrap();
            assert_eq!(available.status, StatusCode::OK);
            assert_eq!(available.headers[CACHE_CONTROL], "no-store");
            assert_eq!(available.body["data"]["state"], "available");
            match self.kind {
                ReadKind::Policy => {
                    assert_eq!(
                        available.body["data"]["policy"]["revisions"]["statusRevision"],
                        "e:status:1:false"
                    );
                    assert_eq!(
                        available.body["data"]["policy"]["rules"][0]["coverage"],
                        "offline"
                    );
                }
                ReadKind::Status => assert_eq!(
                    available.body["data"]["status"]["statusRevision"],
                    "e:status:1:false"
                ),
                ReadKind::Activity | ReadKind::PolicyPreview => {
                    unreachable!("This operation uses its own result")
                }
            }
            assert_eq!(
                agent.post(self.callback(), &reply).await.status,
                StatusCode::NO_CONTENT
            );
            agent
        }
    }

    #[tokio::test]
    async fn live_activity_receipts_bind_to_one_device_connection_and_advance_once() {
        let (test, mut agent) = LiveFirewallTest::start(ReadKind::Status).await;
        let request = |input| test.activity_request(input);
        let read = |agent, input| test.activity_offer(agent, input, false);
        let respond = async |agent: &mut Agent, offer: &Value, result: Value| {
            let envelope = json!({"view":offer["view"], "nonce":offer["read"]["nonce"], "sent":3,"result":result});
            assert_eq!(
                agent
                    .post(paths::FIREWALL_ACTIVITY_REPLY, &envelope)
                    .await
                    .status,
                StatusCode::NO_CONTENT
            );
        };
        let start = json!({"query":{"op":"start","projection":"redacted","limit":2}});
        let (same, initial, browser) = read(agent, start).await;
        agent = same;
        assert_eq!(initial["query"]["op"], "start");
        let history = json!({"state":"page","activity":{"generation":"fixture:activity:1","entries":[{
            "id":"3","first":1,"last":1,"count":1,"kind":"change","change":"rules"
        }],"has_older":true,"can_read_changes":true}});
        let mut wrong = Agent::connect(&test.hub, Some(&test.identity), test.hub.pin())
            .await
            .unwrap();
        respond(&mut wrong, &initial, history.clone()).await;
        assert!(!browser.is_finished());
        let lost = crate::helpers::testing::send(
            test.app.clone(),
            request(
                json!({"receipt":headquarter_protocol::Secret([99; 16]),"query":{"op":"close"}}),
            ),
        )
        .await;
        assert_eq!(lost.body["data"]["result"]["state"], "cursor_reset");

        respond(&mut agent, &initial, history).await;
        let answer = browser.await.unwrap();
        assert_eq!(answer.headers[CACHE_CONTROL], "no-store");
        assert!(answer.body["data"].get("view").is_none());
        let first = answer.body["data"]["receipt"].clone();
        assert!(first.is_string());
        let too_early = crate::helpers::testing::send(
            test.app.clone(),
            request(json!({
                "receipt": first, "query":{"op":"incremental","limit":2}
            })),
        )
        .await;
        assert_eq!(too_early.body["data"]["result"]["state"], "unavailable");
        let next = json!({"receipt":first,"query":{"op":"older_page","limit":2}});
        let (same, older, browser) = read(agent, next.clone()).await;
        agent = same;
        assert_eq!(older["view"], initial["view"]);
        assert_ne!(older["read"]["nonce"], initial["read"]["nonce"]);
        respond(&mut agent, &older, json!({"state":"page","activity":{
            "generation":"fixture:activity:1","entries":[],"has_older":false,"can_read_changes":false
        }})).await;
        let answer = browser.await.unwrap();
        let next_receipt = answer.body["data"]["receipt"].clone();
        assert_ne!(next_receipt, first);
        let replay = crate::helpers::testing::send(test.app.clone(), request(next)).await;
        assert_eq!(replay.body["data"]["result"]["state"], "cursor_reset");
        let (mut agent, delta, browser) = read(
            agent,
            json!({
                "receipt":next_receipt, "query":{"op":"incremental","limit":2}
            }),
        )
        .await;
        respond(
            &mut agent,
            &delta,
            json!({"state":"changes","activity":{
                "generation":"fixture:activity:1","upserts":[],"deleted":["3"],"has_more":false
            }}),
        )
        .await;
        let answer = browser.await.unwrap();
        assert_eq!(
            answer.body["data"]["result"]["activity"]["deleted"],
            json!(["3"])
        );
        let receipt = answer.body["data"]["receipt"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let principal = test.auth.service().verify(&test.admin.token).await.unwrap();
        let device = test
            .hub
            .devices
            .get(&test.hub.admin, test.id)
            .await
            .unwrap();
        let stamp = DeviceStamp::eligible(&device).unwrap();
        let session = principal.session_id.expect("interactive session").as_uuid();
        let caller = Caller::Account {
            id: test.admin.id,
            level: Level::Administrator,
        };
        let authority = test
            .hub
            .devices
            .authorize_firewall_read(
                &caller,
                test.id,
                headquarter_core::FirewallReadKind::Activity,
            )
            .await
            .unwrap();
        let broker = &test.hub.polls.firewall;
        assert!(broker.has_activity_receipt(
            test.id,
            stamp,
            test.admin.id,
            session,
            receipt,
            authority
        ));

        let session_request = |path| {
            Request::post(path)
                .header(
                    axum::http::header::AUTHORIZATION,
                    format!("Bearer {}", test.admin.token),
                )
                .body(axum::body::Body::empty())
                .unwrap()
        };
        let revoke_others = crate::helpers::testing::send(
            test.app.clone(),
            session_request("/api/auth/sessions/revoke-others"),
        )
        .await;
        assert_eq!(revoke_others.status, StatusCode::NO_CONTENT);
        assert!(broker.has_activity_receipt(
            test.id,
            stamp,
            test.admin.id,
            session,
            receipt,
            authority
        ));

        let logout =
            crate::helpers::testing::send(test.app.clone(), session_request("/api/auth/logout"))
                .await;
        assert_eq!(logout.status, StatusCode::NO_CONTENT);
        assert!(!broker.has_activity_receipt(
            test.id,
            stamp,
            test.admin.id,
            session,
            receipt,
            authority
        ));
    }

    #[tokio::test]
    async fn activity_http_repeats_a_complete_first_page_only_with_current_live_proof() {
        let (test, agent) = LiveFirewallTest::start(ReadKind::Status).await;
        let stamp = json!({
            "device":"fixture-daemon","grant_generation":"grant:1",
            "activity_generation":"fixture:activity:1","activity_sequence":"8",
            "cache":{"enabled":true,"generation":"cache:1","status_ttl_seconds":0,
                "rules_ttl_seconds":0,"activity_ttl_seconds":30,"max_memory_mb":1}
        });
        let start = json!({"query":{"op":"start","projection":"redacted","limit":2}});
        let (mut agent, offer, browser) = test.activity_offer(agent, start, true).await;
        assert_eq!(offer["replay"], true);
        let respond = async |agent: &mut Agent, offer: &Value, result: Value, proof: Value| {
            let reply = json!({
                "view":offer["view"],"nonce":offer["read"]["nonce"],"sent":3,
                "result":result,"cache_proof":proof
            });
            assert_eq!(
                agent
                    .post(paths::FIREWALL_ACTIVITY_REPLY, &reply)
                    .await
                    .status,
                StatusCode::NO_CONTENT
            );
        };
        let page = json!({"state":"page","activity":{
            "generation":"fixture:activity:1","has_older":false,"can_read_changes":true,
            "entries":[{"id":"3","first":1,"last":1,"count":1,"kind":"change","change":"rules"}]
        }});
        respond(&mut agent, &offer, page.clone(), stamp.clone()).await;
        let initial = browser.await.unwrap();
        let first = &initial.body["data"]["receipt"];
        assert!(first.is_string());
        assert_eq!(initial.body["data"]["result"], page);
        assert!(initial.body["data"].get("cache_proof").is_none());

        let repeat = |receipt: &Value| json!({"receipt":receipt,"query":{"op":"repeat_first"}});
        let (mut agent, second, browser) = test.activity_offer(agent, repeat(first), true).await;
        assert_eq!(second["query"]["op"], "repeat_first");
        assert_eq!(second["view"], offer["view"]);
        assert_ne!(second["read"]["nonce"], offer["read"]["nonce"]);
        assert!(!browser.is_finished());
        respond(
            &mut agent,
            &second,
            json!({"state":"unchanged"}),
            stamp.clone(),
        )
        .await;
        let repeated = browser.await.unwrap();
        let current = &repeated.body["data"]["receipt"];
        assert!(current.is_string());
        assert_ne!(current, first);
        assert_eq!(repeated.body["data"]["result"], page);
        assert_eq!(repeated.headers[CACHE_CONTROL], "no-store");

        let spent =
            crate::helpers::testing::send(test.app.clone(), test.activity_request(repeat(first)))
                .await;
        assert_eq!(spent.body["data"]["result"]["state"], "cursor_reset");

        let (mut agent, changed, browser) = test.activity_offer(agent, repeat(current), true).await;
        let mut newer = stamp;
        newer["activity_sequence"] = json!("9");
        respond(&mut agent, &changed, json!({"state":"unchanged"}), newer).await;
        let reset = browser.await.unwrap();
        assert_eq!(reset.body["data"]["result"]["state"], "cursor_reset");
        assert!(reset.body["data"]["receipt"].is_null());
    }

    #[tokio::test]
    async fn activity_valkey_replays_only_with_a_live_receipt_and_verified_instance() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let endpoint =
            crate::FirewallValkeyUrl::parse(&format!("redis://headquarter:disposable@{address}/0"))
                .unwrap();
        let mut config = crate::helpers::testing::config();
        config.firewall_cache = crate::FirewallCacheConfig::Valkey(Some(endpoint));
        let (stored, acknowledged) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve_activity_cache_fixture(listener, stored));
        let (test, agent) = LiveFirewallTest::start_with_config(ReadKind::Status, config).await;

        let stamp = json!({
            "device":"fixture-daemon","grant_generation":"grant:1",
            "activity_generation":"fixture:activity:1","activity_sequence":"8",
            "cache":{"enabled":true,"generation":"cache:1","status_ttl_seconds":0,
                "rules_ttl_seconds":0,"activity_ttl_seconds":30,"max_memory_mb":1}
        });
        let page = json!({"state":"page","activity":{
            "generation":"fixture:activity:1","has_older":false,"can_read_changes":true,
            "entries":[{"id":"3","first":1,"last":1,"count":1,"kind":"change","change":"rules"}]
        }});
        let (agent, receipt) = start_valkey_activity(&test, agent, &page, &stamp).await;
        tokio::time::timeout(Duration::from_secs(2), acknowledged)
            .await
            .unwrap()
            .unwrap();

        let repeat = |receipt: &Value| json!({"receipt":receipt,"query":{"op":"repeat_first"}});
        let (mut agent, hit, browser) = test.activity_offer(agent, repeat(&receipt), true).await;
        assert_eq!(hit["query"]["op"], "repeat_first");
        assert!(!browser.is_finished());
        post_cached_activity(&mut agent, &hit, json!({"state":"unchanged"}), Some(&stamp)).await;
        let hit = browser.await.unwrap();
        let current = &hit.body["data"]["receipt"];
        assert!(current.is_string());
        assert_ne!(current, &receipt);
        assert_eq!(hit.body["data"]["result"], page);

        let spent = crate::helpers::testing::send(
            test.app.clone(),
            test.activity_request(repeat(&receipt)),
        )
        .await;
        assert_eq!(spent.body["data"]["result"]["state"], "cursor_reset");

        let (agent, miss, browser) = test.activity_offer(agent, repeat(current), true).await;
        assert!(miss.is_null());
        let miss = browser.await.unwrap();
        assert_eq!(miss.body["data"]["result"]["state"], "unavailable");
        assert_eq!(&miss.body["data"]["receipt"], current);

        let (mut agent, restart, browser) = test.activity_offer(agent, repeat(current), true).await;
        assert_eq!(restart["query"]["op"], "repeat_first");
        post_cached_activity(
            &mut agent,
            &restart,
            json!({"state":"unchanged"}),
            Some(&stamp),
        )
        .await;
        let reset = browser.await.unwrap();
        assert_eq!(reset.headers[CACHE_CONTROL], "no-store");
        assert_eq!(reset.body["data"]["result"]["state"], "cursor_reset");
        assert!(reset.body["data"]["receipt"].is_null());
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn activity_forwarder_keeps_redacted_receipts_on_the_live_owner() {
        use crate::helpers::firewall_worker::tests::TestSocket;
        use crate::helpers::testing;

        let socket = TestSocket::new().unwrap();
        let (mut test, agent) = LiveFirewallTest::start(ReadKind::Status).await;
        let (agent, private_receipt) = start_private_activity(&test, agent).await;
        let owner_app = test.app.clone();
        let owner = start_firewall_forwarder(&mut test, socket.path()).await;

        let private_start =
            json!({"query":{"op":"start","projection":"with_destinations","limit":2}});
        let refused = testing::send(test.app.clone(), test.activity_request(private_start)).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert!(refused.body.get("data").is_none());

        let close_private = json!({"receipt":private_receipt,"query":{"op":"close"}});
        let wrong_worker = testing::send(
            test.app.clone(),
            test.activity_request(close_private.clone()),
        )
        .await;
        assert_eq!(wrong_worker.body["data"]["result"]["state"], "cursor_reset");
        assert!(wrong_worker.body["data"]["receipt"].is_null());

        let forwarder = std::mem::replace(&mut test.app, owner_app.clone());
        let (mut agent, close, browser) = test.activity_offer(agent, close_private, true).await;
        assert_eq!(close["query"]["op"], "close");
        post_cached_activity(&mut agent, &close, json!({"state":"closed"}), None).await;
        assert_eq!(
            browser.await.unwrap().body["data"]["result"]["state"],
            "closed"
        );
        test.app = forwarder;

        let (agent, receipt) = repeat_forwarded_activity(&test, agent).await;
        let invalid = testing::send(
            test.app.clone(),
            test.activity_request(
                json!({"receipt":receipt,"query":{"op":"incremental","limit":0}}),
            ),
        )
        .await;
        assert_eq!(invalid.status, StatusCode::BAD_REQUEST);

        let continuation = json!({"receipt":receipt,"query":{"op":"close"}});
        let (_agent, dispatched, browser) =
            test.activity_offer(agent, continuation.clone(), true).await;
        assert_eq!(dispatched["query"]["op"], "close");
        owner.abort();
        assert!(owner.await.unwrap_err().is_cancelled());
        let lost = browser.await.unwrap();
        assert_eq!(lost.headers[CACHE_CONTROL], "no-store");
        assert_eq!(lost.body["data"]["result"]["state"], "cursor_reset");
        assert!(lost.body["data"]["receipt"].is_null());

        let spent = testing::send(owner_app, test.activity_request(continuation)).await;
        assert_eq!(spent.body["data"]["result"]["state"], "cursor_reset");
    }

    #[cfg(target_os = "linux")]
    async fn start_private_activity(test: &LiveFirewallTest, agent: Agent) -> (Agent, Value) {
        let start = json!({"query":{"op":"start","projection":"with_destinations","limit":2}});
        let (mut agent, offer, browser) = test.activity_offer(agent, start, true).await;
        let page = json!({"state":"page","activity":{
            "generation":"activity:private","has_older":false,"can_read_changes":true,
            "entries":[{
                "id":"private:1","first":1,"last":1,"count":1,"kind":"allowed",
                "target":{"kind":"container","id":"fixture-container"},
                "domain":"private.example"
            }]
        }});
        post_cached_activity(&mut agent, &offer, page, None).await;
        let opened = browser.await.unwrap();
        assert_eq!(
            opened.body["data"]["result"]["activity"]["entries"][0]["domain"],
            "private.example"
        );
        let receipt = opened.body["data"]["receipt"].clone();
        assert!(receipt.is_string());
        (agent, receipt)
    }

    #[cfg(target_os = "linux")]
    async fn repeat_forwarded_activity(test: &LiveFirewallTest, agent: Agent) -> (Agent, Value) {
        let start = json!({"query":{"op":"start","projection":"redacted","limit":2}});
        let (mut agent, offer, browser) = test.activity_offer(agent, start, true).await;
        let stamp = json!({
            "device":"fixture-daemon","grant_generation":"grant:1",
            "activity_generation":"activity:forwarded","activity_sequence":"8",
            "cache":{"enabled":true,"generation":"cache:1","status_ttl_seconds":0,
                "rules_ttl_seconds":0,"activity_ttl_seconds":30,"max_memory_mb":1}
        });
        let page = json!({"state":"page","activity":{
            "generation":"activity:forwarded","has_older":false,"can_read_changes":true,
            "entries":[{"id":"3","first":1,"last":1,"count":1,"kind":"change","change":"rules"}]
        }});
        post_cached_activity(&mut agent, &offer, page.clone(), Some(&stamp)).await;
        let first = browser.await.unwrap();
        let receipt = &first.body["data"]["receipt"];
        assert!(receipt.is_string());
        assert_eq!(first.body["data"]["result"], page);

        let repeat = json!({"receipt":receipt,"query":{"op":"repeat_first"}});
        let (mut agent, repeat, browser) = test.activity_offer(agent, repeat, true).await;
        assert_eq!(repeat["view"], offer["view"]);
        assert_eq!(repeat["query"]["op"], "repeat_first");
        assert!(!browser.is_finished());
        post_cached_activity(
            &mut agent,
            &repeat,
            json!({"state":"unchanged"}),
            Some(&stamp),
        )
        .await;
        let repeated = browser.await.unwrap();
        assert_eq!(repeated.headers[CACHE_CONTROL], "no-store");
        assert_eq!(repeated.body["data"]["result"], page);
        let next = repeated.body["data"]["receipt"].clone();
        assert!(next.is_string());
        assert_ne!(&next, receipt);
        (agent, next)
    }

    async fn start_valkey_activity(
        test: &LiveFirewallTest,
        agent: Agent,
        page: &Value,
        proof: &Value,
    ) -> (Agent, Value) {
        let with_destinations =
            json!({"query":{"op":"start","projection":"with_destinations","limit":2}});
        let (mut agent, sensitive, browser) =
            test.activity_offer(agent, with_destinations, true).await;
        assert_ne!(sensitive["replay"], true);
        let mut private_page = page.clone();
        private_page["activity"]["entries"] = json!([{
            "id":"private:1","first":1,"last":1,"count":1,"kind":"allowed",
            "target":{"kind":"container","id":"fixture-container"},
            "domain":"private.example"
        }]);
        post_cached_activity(&mut agent, &sensitive, private_page, None).await;
        let sensitive = browser.await.unwrap();
        assert_eq!(
            sensitive.body["data"]["result"]["activity"]["entries"][0]["domain"],
            "private.example"
        );

        let redacted = json!({"query":{"op":"start","projection":"redacted","limit":2}});
        let (mut agent, offer, browser) = test.activity_offer(agent, redacted, true).await;
        assert_eq!(offer["replay"], true);
        post_cached_activity(&mut agent, &offer, page.clone(), Some(proof)).await;
        let first = browser.await.unwrap();
        assert_eq!(&first.body["data"]["result"], page);
        let receipt = first.body["data"]["receipt"].clone();
        assert!(receipt.is_string());
        (agent, receipt)
    }

    async fn post_cached_activity(
        agent: &mut Agent,
        offer: &Value,
        result: Value,
        proof: Option<&Value>,
    ) {
        let mut reply = json!({
            "view":offer["view"],"nonce":offer["read"]["nonce"],"sent":3,
            "result":result
        });
        if let Some(proof) = proof {
            reply["cache_proof"] = proof.clone();
        }
        assert_eq!(
            agent
                .post(paths::FIREWALL_ACTIVITY_REPLY, &reply)
                .await
                .status,
            StatusCode::NO_CONTENT
        );
    }

    async fn serve_activity_cache_fixture(
        listener: TcpListener,
        stored: tokio::sync::oneshot::Sender<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use crate::helpers::firewall_cache::tests::{admit, bulk, command, info};

        let info = info();
        let restarted = info
            .lines()
            .find_map(|line| line.strip_prefix("run_id:"))
            .map(|run_id| info.replace(run_id, &"f".repeat(40)))
            .unwrap();
        let mut socket = admit(&listener, &info).await;
        let put = command(&mut socket).await;
        assert_eq!(put[0], "PSETEX");
        assert!(put[1].starts_with("hq:firewall:"));
        assert!(put[2].parse::<u64>().unwrap() <= 30_000);
        assert!(!put[3].contains("private.example"));
        let mut page = String::new();
        bulk(&mut page, &put[3]);
        socket.write_all(b"+OK\r\n").await.unwrap();
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        drop(socket);
        stored.send(()).unwrap();

        for final_instance in [Some(info.as_str()), None, Some(restarted.as_str())] {
            let mut socket = admit(&listener, &info).await;
            assert_eq!(command(&mut socket).await, ["GET", &put[1]]);
            let body = if final_instance.is_some() {
                page.as_bytes()
            } else {
                b"-ERR temporarily unavailable\r\n"
            };
            socket.write_all(body).await.unwrap();
            drop(socket);
            if let Some(instance) = final_instance {
                let mut socket = admit(&listener, instance).await;
                assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            }
        }

        let mut socket = admit(&listener, &restarted).await;
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
    }

    async fn scoped_container_test_forwarder(
        test: &mut LiveFirewallTest,
        socket: &std::path::Path,
        config: crate::AppConfig,
    ) -> tokio::task::JoinHandle<()> {
        use crate::helpers::testing::send;

        let device_path = format!("/api/v1/devices/{}", test.id);
        let session = format!("Bearer {}", test.admin.token);
        let get = || {
            Request::get(&device_path)
                .header(axum::http::header::AUTHORIZATION, &session)
                .body(axum::body::Body::empty())
                .unwrap()
        };
        let direct = send(test.app.clone(), get()).await;
        assert_eq!(direct.body["data"]["firewallPreview"], true);
        let owner = start_firewall_forwarder_config(test, socket, config).await;
        let forwarded = send(test.app.clone(), get()).await;
        assert_eq!(forwarded.status, StatusCode::NOT_FOUND);

        owner
    }

    #[tokio::test]
    async fn container_activity_history_requires_live_policy_and_projects_exact_receipts() {
        use crate::helpers::testing::send;

        #[cfg(target_os = "linux")]
        let socket = crate::helpers::firewall_worker::tests::TestSocket::new().unwrap();
        #[cfg(target_os = "linux")]
        let modes = [None, Some(socket.path())];
        #[cfg(not(target_os = "linux"))]
        let modes = [None];

        for socket in modes {
            let mut config = crate::helpers::testing::config();
            config.palladium = crate::config::PalladiumConfig::new(true, None);
            let (mut test, agent) =
                LiveFirewallTest::start_with_config(ReadKind::Policy, config.clone()).await;
            let owner = if let Some(socket) = socket {
                Some(scoped_container_test_forwarder(&mut test, socket, config).await)
            } else {
                None
            };
            let container = json!({
                "targetId":"local-id","runtime":"docker","instance":"system","ownerUid":0,
                "incarnation":"current-incarnation"
            });
            let start = json!({
                "container":container, "query":{"op":"start","projection":"redacted","limit":3}
            });
            let reader = crate::helpers::testing::account(
                &test.auth,
                &test.admin,
                "history_reader",
                rsauth::Role::Administrator,
            )
            .await;
            test.hub
                .devices
                .set_firewall_read_grant(
                    &Caller::Account {
                        id: test.admin.id,
                        level: Level::Administrator,
                    },
                    test.id,
                    0,
                    headquarter_core::FirewallReadGrantInput {
                        grantee: reader.id,
                        scope: headquarter_core::FirewallReadScope {
                            policy: false,
                            activity: true,
                            destinations: false,
                            policy_destinations: false,
                            management: false,
                        },
                        expires_at: None,
                    },
                )
                .await
                .unwrap();
            let mut activity_only = test.activity_request(start.clone());
            activity_only.headers_mut().insert(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {}", reader.token).parse().unwrap(),
            );
            let denied = send(test.app.clone(), activity_only).await;
            assert_eq!(denied.status, StatusCode::FORBIDDEN);
            assert!(denied.body.get("data").is_none());

            let (agent, absent, rejected) = test.activity_offer(agent, start.clone(), true).await;
            assert!(absent.is_null());
            let rejected = rejected.await.unwrap();
            assert_eq!(rejected.body["data"]["result"]["state"], "cursor_reset");
            assert!(rejected.body["data"]["receipt"].is_null());

            let (mut agent, policy, browser) = test
                .conditional_request_with_bindings(agent, &test.admin.token, false, false, true)
                .await;
            let mut policy_reply = test.reply(policy["firewall_policy"]["nonce"].clone());
            let snapshot = &mut policy_reply["result"]["snapshot"];
            snapshot["revisions"]["inventory_revision"] = json!("active-inventory");
            snapshot["rules"][0]["coverage"] = json!("unsupported");
            snapshot["workloads"] = json!([{
                "target":{"kind":"container","id":"local-id"},"display_name":"worker",
                "runtime":"docker","instance":"system","owner_uid":0,
                "incarnation":"current-incarnation","coverage":"unsupported","reason":"first_packet_unverified"
            }]);
            assert_eq!(
                agent
                    .post(paths::FIREWALL_POLICY, &policy_reply)
                    .await
                    .status,
                StatusCode::NO_CONTENT
            );
            assert_eq!(browser.await.unwrap().body["data"]["state"], "available");

            let (mut agent, offer, browser) = test.activity_offer(agent, start, true).await;
            assert_eq!(offer["query"]["op"], "start");
            assert!(offer.get("replay").is_none());
            assert!(offer["query"].get("container").is_none());
            let traffic = |id, target, incarnation| {
                json!({
                    "id":id,"first":1,"last":1,"count":1,"kind":"allowed",
                    "target":{"kind":"container","id":target},"incarnation":incarnation
                })
            };
            let respond = async |agent: &mut Agent,
                                 offer: &Value,
                                 entries: Vec<Value>,
                                 has_older,
                                 can_read_changes| {
                assert_eq!(agent.post(paths::FIREWALL_ACTIVITY_REPLY, &json!({
                    "view":offer["view"],"nonce":offer["read"]["nonce"],"sent":3,
                    "result":{"state":"page","activity":{
                        "generation":"activity:one","entries":entries,"has_older":has_older,
                        "can_read_changes":can_read_changes
                    }}
                })).await.status, StatusCode::NO_CONTENT);
            };
            let matching = traffic("match", "local-id", "current-incarnation");
            respond(
                &mut agent,
                &offer,
                vec![
                    matching.clone(),
                    traffic("old", "local-id", "old-incarnation"),
                    traffic("other", "other-id", "current-incarnation"),
                ],
                true,
                true,
            )
            .await;
            let page = browser.await.unwrap();
            assert_eq!(page.headers[CACHE_CONTROL], "no-store");
            let body = &page.body["data"];
            assert!(body["receipt"].is_string());
            assert_eq!(body["result"]["activity"]["entries"], json!([matching]));
            assert_eq!(body["result"]["activity"]["has_older"], true);
            assert_eq!(body["result"]["activity"]["can_read_changes"], true);
            let receipt = &body["receipt"];

            let incremental = json!({"op":"incremental","limit":5});
            let premature = send(
                test.app.clone(),
                test.activity_request(json!({
                    "container":container,"receipt":receipt,"query":incremental
                })),
            )
            .await;
            assert_eq!(premature.body["data"]["result"]["state"], "cursor_reset");

            let older = json!({"op":"older_page","limit":2});
            let unscoped = send(
                test.app.clone(),
                test.activity_request(json!({
                    "receipt":receipt,"query":older
                })),
            )
            .await;
            assert_eq!(unscoped.body["data"]["result"]["state"], "cursor_reset");
            let mut wrong_owner = container.clone();
            wrong_owner["ownerUid"] = json!(1000);
            let (agent, absent, wrong) = test
                .activity_offer(
                    agent,
                    json!({
                        "container":wrong_owner,"receipt":receipt,"query":older
                    }),
                    true,
                )
                .await;
            assert!(absent.is_null());
            assert_eq!(
                wrong.await.unwrap().body["data"]["result"]["state"],
                "cursor_reset"
            );

            let (mut agent, offer, browser) = test
                .activity_offer(
                    agent,
                    json!({
                        "container":container,"receipt":receipt,"query":older
                    }),
                    true,
                )
                .await;
            assert_eq!(offer["query"]["op"], "older_page");
            respond(
                &mut agent,
                &offer,
                vec![traffic("other", "other-id", "later")],
                true,
                false,
            )
            .await;
            let older_page = browser.await.unwrap();
            let data = &older_page.body["data"];
            assert_eq!(data["result"]["activity"]["entries"], json!([]));
            assert_eq!(data["result"]["activity"]["has_older"], true);
            assert_ne!(data["receipt"], *receipt);

            let (mut agent, final_page, browser) = test
                .activity_offer(
                    agent,
                    json!({
                        "container":container,"receipt":data["receipt"],"query":older
                    }),
                    true,
                )
                .await;
            respond(
                &mut agent,
                &final_page,
                vec![traffic("before", "local-id", "current-incarnation")],
                false,
                false,
            )
            .await;
            let final_page = browser.await.unwrap();
            let (mut agent, updates, browser) = test.activity_offer(agent, json!({
                "container":container,"receipt":final_page.body["data"]["receipt"],"query":incremental
            }), true).await;
            assert_eq!(updates["query"]["op"], "incremental");
            let visible = traffic("new", "local-id", "current-incarnation");
            let reply = json!({
                "view":updates["view"],"nonce":updates["read"]["nonce"],"sent":3,
                "result":{"state":"changes","activity":{
                    "generation":"activity:one",
                    "upserts":[visible, traffic("foreign", "other-id", "current-incarnation")],
                    "deleted":["match","unseen"],
                    "has_more":true
                }}
            });
            assert_eq!(
                agent
                    .post(paths::FIREWALL_ACTIVITY_REPLY, &reply)
                    .await
                    .status,
                StatusCode::NO_CONTENT
            );
            let updates = browser.await.unwrap();
            let data = &updates.body["data"];
            assert_eq!(data["result"]["activity"]["upserts"], json!([visible]));
            assert_eq!(data["result"]["activity"]["deleted"], json!(["match"]));
            assert_eq!(data["result"]["activity"]["has_more"], true);
            let previous = data["receipt"].clone();
            drop(agent);
            let reconnect = Agent::connect(&test.hub, Some(&test.identity), test.hub.pin())
                .await
                .unwrap();
            let (_, absent, reset) = test
                .activity_offer(
                    reconnect,
                    json!({
                        "container":container,"receipt":previous,"query":incremental
                    }),
                    true,
                )
                .await;
            assert!(absent.is_null());
            assert_eq!(
                reset.await.unwrap().body["data"]["result"]["state"],
                "cursor_reset"
            );
            if let Some(owner) = owner {
                owner.abort();
                assert!(owner.await.unwrap_err().is_cancelled());
            }
        }
    }

    #[tokio::test]
    async fn firewall_http_distinguishes_recent_no_poll_offline_and_unsupported_agent() {
        use crate::helpers::testing::send;

        let (test, mut agent) = LiveFirewallTest::start(ReadKind::Status).await;
        let reads = async |expected: &str, activity_expected: &str| {
            let status = test.browser_request_for(ReadKind::Status, &test.admin.token);
            let policy = test.browser_request_for(ReadKind::Policy, &test.admin.token);
            let activity = test.activity_request(json!({
                "query":{"op":"start","projection":"redacted","limit":2}
            }));
            let (status, policy, activity) = tokio::join!(
                send(test.app.clone(), status),
                send(test.app.clone(), policy),
                send(test.app.clone(), activity),
            );
            for response in [&status, &policy, &activity] {
                assert_eq!(response.status, StatusCode::OK);
                assert_eq!(response.headers[CACHE_CONTROL], "no-store");
            }
            assert_eq!(status.body["data"]["state"], expected);
            assert_eq!(policy.body["data"]["state"], expected);
            assert_eq!(activity.body["data"]["result"]["state"], activity_expected);
            assert!(activity.body["data"]["receipt"].is_null());
        };
        reads("unavailable", "unavailable").await;
        // The fixture uses a one-second Linux wait, so its heartbeat window is 17 seconds.
        test.hub.clock.advance(jiff::SignedDuration::from_secs(18));
        reads("offline", "offline").await;

        let settings = test.settings;
        let waiting = tokio::spawn(async move {
            agent
                .post(paths::POLL, &json!({"settings":settings,"sent":2}))
                .await
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while !test.hub.polls.firewall.is_held(test.id) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("held poll without firewall opt-in");
        reads("unsupportedAgent", "unsupported_agent").await;
        let reply = waiting.await.unwrap();
        assert_eq!(reply.status, StatusCode::OK);
        assert!(reply.body.get("firewall_status").is_none());
        assert!(reply.body.get("firewall_policy").is_none());
        assert!(reply.body.get("firewall_activity").is_none());
    }

    #[tokio::test]
    async fn live_firewall_status_returns_only_from_the_held_tls_connection() {
        let (test, agent) = LiveFirewallTest::start(ReadKind::Status).await;
        let agent = test.successful_read(agent).await;
        let (mut agent, nonce, result) = test.request(agent).await;
        let principal = test.auth.service().verify(&test.admin.token).await.unwrap();
        test.auth
            .sessions()
            .unwrap()
            .logout(&principal)
            .await
            .unwrap();
        assert_eq!(
            agent.post(test.callback(), &test.reply(nonce)).await.status,
            StatusCode::NO_CONTENT
        );
        let refused = result.await.unwrap();
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert!(refused.body.get("data").is_none());
    }

    #[tokio::test]
    async fn firewall_grants_authorize_live_reads_and_reissued_scope_cannot_restore_an_activity_receipt()
     {
        use headquarter_core::{FirewallReadGrantInput, FirewallReadScope};

        let (test, agent) = LiveFirewallTest::start(ReadKind::Policy).await;
        let reader = crate::helpers::testing::account(
            &test.auth,
            &test.admin,
            "firewall_reader",
            rsauth::Role::Administrator,
        )
        .await;
        let owner = Caller::Account {
            id: test.admin.id,
            level: Level::Administrator,
        };
        let grant = async |revision, activity, destinations| {
            test.hub
                .devices
                .set_firewall_read_grant(
                    &owner,
                    test.id,
                    revision,
                    FirewallReadGrantInput {
                        grantee: reader.id,
                        scope: FirewallReadScope {
                            policy: true,
                            activity,
                            destinations,
                            policy_destinations: false,
                            management: false,
                        },
                        expires_at: None,
                    },
                )
                .await
                .unwrap()
        };
        let activity_request = |query: Value, receipt: Value| {
            Request::post(format!("/api/v1/devices/{}/firewall/activity", test.id))
                .header(
                    axum::http::header::AUTHORIZATION,
                    format!("Bearer {}", reader.token),
                )
                .header(CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({"query":query,"receipt":receipt}).to_string(),
                ))
                .unwrap()
        };
        let policy_request = || test.browser_request(&reader.token);
        let run = async |mut agent: Agent, request| {
            let settings = test.settings;
            let poll = tokio::spawn(async move {
                let result = agent.post(paths::POLL, &json!({
                    "settings":settings,"firewall_policy":true,"firewall_activity":true,"sent":2
                })).await;
                (agent, result)
            });
            tokio::time::timeout(Duration::from_secs(1), async {
                while !test.hub.polls.firewall.is_held(test.id) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            let browser = tokio::spawn(crate::helpers::testing::send(test.app.clone(), request));
            let (agent, offer) = poll.await.unwrap();
            (agent, offer.body, browser)
        };
        let start = json!({"op":"start","projection":"redacted","limit":2});
        let policy_only = grant(0, false, false).await;
        let refused = crate::helpers::testing::send(
            test.app.clone(),
            activity_request(start.clone(), Value::Null),
        )
        .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        let (mut agent, policy, browser) = run(agent, policy_request()).await;
        let nonce = policy["firewall_policy"]["nonce"].clone();
        assert!(nonce.is_string());
        agent.post(test.callback(), &test.reply(nonce)).await;
        assert_eq!(browser.await.unwrap().body["data"]["state"], "available");

        let redacted = grant(policy_only, true, false).await;
        let refused = crate::helpers::testing::send(
            test.app.clone(),
            activity_request(
                json!({"op":"start","projection":"with_destinations","limit":2}),
                Value::Null,
            ),
        )
        .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        let (mut agent, activity, browser) = run(agent, activity_request(start, Value::Null)).await;
        let offer = &activity["firewall_activity"];
        assert_eq!(offer["query"]["projection"], "redacted");
        agent.post(paths::FIREWALL_ACTIVITY_REPLY, &json!({
            "view":offer["view"],"nonce":offer["read"]["nonce"],"sent":3,
            "result":{"state":"page","activity":{
                "generation":"fixture:activity:1","entries":[],"has_older":false,"can_read_changes":true
            }}
        })).await;
        let receipt = browser.await.unwrap().body["data"]["receipt"].clone();
        assert!(receipt.is_string());

        let reissued = grant(redacted, true, true).await;
        let stale = crate::helpers::testing::send(
            test.app.clone(),
            activity_request(json!({"op":"incremental","limit":2}), receipt),
        )
        .await;
        assert_eq!(stale.body["data"]["result"]["state"], "cursor_reset");

        let (mut agent, policy, browser) = run(agent, policy_request()).await;
        test.hub
            .devices
            .revoke_firewall_read_grant(&owner, test.id, reissued, reader.id)
            .await
            .unwrap();
        test.hub.polls.firewall.invalidate_granted_reads(test.id);
        agent
            .post(
                test.callback(),
                &test.reply(policy["firewall_policy"]["nonce"].clone()),
            )
            .await;
        let refused = browser.await.unwrap();
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert!(refused.body.get("data").is_none());
    }

    #[tokio::test]
    async fn firewall_status_http_coalesces_only_the_same_interactive_session() {
        let (test, agent) = LiveFirewallTest::start(ReadKind::Status).await;
        let other = crate::helpers::testing::sign_in(&test.auth, "admin").await;
        assert_eq!(other.id, test.admin.id);
        let principal = test.auth.service().verify(&test.admin.token).await.unwrap();
        let other_principal = test.auth.service().verify(&other.token).await.unwrap();
        assert_ne!(principal.session_id, other_principal.session_id);

        let (mut agent, nonce, leader) = test.request(agent).await;
        let follower = tokio::spawn(crate::helpers::testing::send(
            test.app.clone(),
            test.browser_request(&test.admin.token),
        ));
        tokio::time::timeout(Duration::from_secs(1), async {
            while test.hub.polls.firewall.readers(test.id) != 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("same-session status follower joined the one held read");

        let busy = tokio::time::timeout(
            Duration::from_secs(1),
            crate::helpers::testing::send(test.app.clone(), test.browser_request(&other.token)),
        )
        .await
        .expect("a separate session did not join the held read");
        assert_eq!(busy.status, StatusCode::OK);
        assert_eq!(busy.body["data"]["state"], "unavailable");
        assert_eq!(test.hub.polls.firewall.readers(test.id), 2);

        assert_eq!(
            agent.post(test.callback(), &test.reply(nonce)).await.status,
            StatusCode::NO_CONTENT
        );
        let first = leader.await.unwrap();
        let second = follower.await.unwrap();
        for answer in [&first, &second] {
            assert_eq!(answer.status, StatusCode::OK);
            assert_eq!(answer.headers[CACHE_CONTROL], "no-store");
            assert_eq!(answer.body["data"]["state"], "available");
        }
        assert_eq!(first.body, second.body);
        assert_eq!(test.hub.polls.firewall.readers(test.id), 0);
    }

    #[tokio::test]
    async fn live_firewall_status_and_policy_report_expired_reads() {
        let read_without_reply = async |kind| {
            let (test, agent) = LiveFirewallTest::start(kind).await;
            let (_agent, _offer, response) = test.request(agent).await;
            let response = response.await.unwrap();
            assert_eq!(response.status, StatusCode::OK);
            assert_eq!(response.headers[CACHE_CONTROL], "no-store");
            assert_eq!(response.body["data"], json!({ "state": "timedOut" }));
            assert_eq!(test.hub.polls.firewall.readers(test.id), 0);
        };
        tokio::join!(
            read_without_reply(ReadKind::Status),
            read_without_reply(ReadKind::Policy),
        );
    }

    #[tokio::test]
    async fn device_detail_advertises_firewall_preview_only_with_current_management_access() {
        use headquarter_core::{Clock, FirewallReadGrantInput, FirewallReadScope};

        use crate::helpers::testing;

        let mut config = testing::config();
        config.palladium = crate::config::PalladiumConfig::new(true, None);
        let (test, _agent) = LiveFirewallTest::start_with_config(ReadKind::Policy, config).await;
        let get = async |path: &str, token: &str| {
            let request = Request::get(path)
                .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap();
            let response = testing::send(test.app.clone(), request).await;
            assert_eq!(response.status, StatusCode::OK);
            response.body
        };
        let path = format!("/api/v1/devices/{}", test.id);
        let owner = Caller::Account {
            id: test.admin.id,
            level: Level::Administrator,
        };
        assert_eq!(
            get(&path, &test.admin.token).await["data"]["firewallPreview"],
            true
        );
        let list = get("/api/v1/devices", &test.admin.token).await;
        assert!(list["items"][0].get("firewallPreview").is_none());

        let delegate = testing::account(
            &test.auth,
            &test.admin,
            "preview_delegate",
            rsauth::Role::Administrator,
        )
        .await;
        assert!(
            get(&path, &delegate.token).await["data"]
                .get("firewallPreview")
                .is_none()
        );
        let mut grant = FirewallReadGrantInput {
            grantee: delegate.id,
            scope: FirewallReadScope {
                policy: false,
                activity: false,
                destinations: false,
                policy_destinations: false,
                management: true,
            },
            expires_at: Some(test.hub.clock.now() + jiff::SignedDuration::from_secs(5)),
        };
        let revision = test
            .hub
            .devices
            .set_firewall_read_grant(&owner, test.id, 0, grant)
            .await
            .unwrap();
        assert!(
            get(&path, &delegate.token).await["data"]
                .get("firewallPreview")
                .is_none()
        );
        grant.scope.policy = true;
        let revision = test
            .hub
            .devices
            .set_firewall_read_grant(&owner, test.id, revision, grant)
            .await
            .unwrap();
        assert_eq!(
            get(&path, &delegate.token).await["data"]["firewallPreview"],
            true
        );

        test.hub.clock.advance(jiff::SignedDuration::from_secs(6));
        let expired = get(&path, &delegate.token).await;
        assert_eq!(expired["data"]["online"], true);
        assert!(expired["data"].get("firewallPreview").is_none());

        test.hub
            .devices
            .revoke_firewall_read_grant(&owner, test.id, revision, delegate.id)
            .await
            .unwrap();
        assert!(
            get(&path, &delegate.token).await["data"]
                .get("firewallPreview")
                .is_none()
        );

        let restrict = Request::patch(&path)
            .header(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {}", test.admin.token),
            )
            .header(CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(r#"{"readOnly":true}"#))
            .unwrap();
        assert_eq!(
            testing::send(test.app.clone(), restrict).await.status,
            StatusCode::OK
        );
        let read_only = get(&path, &test.admin.token).await;
        assert_eq!(read_only["data"]["readOnly"], true);
        assert!(read_only["data"].get("firewallPreview").is_none());

        test.hub.clock.advance(jiff::SignedDuration::from_secs(120));
        let offline = get(&path, &test.admin.token).await;
        assert_eq!(offline["data"]["online"], false);
        assert!(offline["data"].get("firewallPreview").is_none());
    }

    #[tokio::test]
    async fn firewall_policy_http_reuses_only_with_live_proof_and_bypasses_on_refresh() {
        let (test, agent) = LiveFirewallTest::start(ReadKind::Policy).await;
        let proof = json!({"version":1,"stamp":{
            "device":"fixture-daemon","grant_generation":"grant:1",
            "cache":{"enabled":true,"generation":"cache:1","status_ttl_seconds":30,
                "rules_ttl_seconds":30,"activity_ttl_seconds":30,"max_memory_mb":1},
            "revisions":{"rules_revision":"r:1","status_revision":"e:status:1:false","inventory_revision":null}
        }});
        let respond = async |agent: &mut Agent, reply: Value| {
            assert_eq!(
                agent.post(paths::FIREWALL_POLICY, &reply).await.status,
                StatusCode::NO_CONTENT
            );
        };
        let (mut agent, initial, result) = test
            .conditional_request(agent, &test.admin.token, false, false)
            .await;
        assert_eq!(initial["firewall_policy_conditional"], json!({}));
        let mut full = test.reply(initial["firewall_policy"]["nonce"].clone());
        full["proof"] = proof.clone();
        respond(&mut agent, full.clone()).await;
        let initial = result.await.unwrap();
        assert_eq!(initial.status, StatusCode::OK);
        assert_eq!(initial.headers[CACHE_CONTROL], "no-store");
        assert_eq!(initial.body["data"]["state"], "available");
        assert!(initial.body["data"].get("proof").is_none());

        let (mut agent, hit, result) = test
            .conditional_request(agent, &test.admin.token, false, false)
            .await;
        assert_eq!(hit["firewall_policy_conditional"]["known"], proof["stamp"]);
        respond(
            &mut agent,
            json!({"nonce":hit["firewall_policy"]["nonce"],"sent":3,
            "result":{"state":"unchanged"},"proof":proof}),
        )
        .await;
        assert_eq!(result.await.unwrap().body, initial.body);

        let (mut agent, forced, result) = test
            .conditional_request(agent, &test.admin.token, true, false)
            .await;
        assert_eq!(forced["firewall_policy_conditional"], json!({}));
        full["nonce"] = forced["firewall_policy"]["nonce"].clone();
        respond(&mut agent, full.clone()).await;
        assert_eq!(result.await.unwrap().body, initial.body);

        let (mut agent, sensitive, result) = test
            .conditional_request(agent, &test.admin.token, false, true)
            .await;
        assert_eq!(
            sensitive["firewall_policy_conditional"],
            json!({"with_destinations":true})
        );
        let mut destinations = full.clone();
        destinations["nonce"] = sensitive["firewall_policy"]["nonce"].clone();
        destinations["result"]["snapshot"]["with_destinations"] = json!(true);
        destinations["result"]["snapshot"]["rules"][0]["destinations"] = json!({"saved_sites":[]});
        respond(&mut agent, destinations).await;
        let sensitive = result.await.unwrap().body;
        assert_eq!(sensitive["data"]["policy"]["withDestinations"], true);
        assert_eq!(
            sensitive["data"]["policy"]["rules"][0]["destinations"]["savedSites"],
            json!([])
        );

        let (mut agent, hit, result) = test
            .conditional_request(agent, &test.admin.token, false, true)
            .await;
        assert_eq!(
            hit["firewall_policy_conditional"]["with_destinations"],
            true
        );
        assert_eq!(hit["firewall_policy_conditional"]["known"], proof["stamp"]);
        respond(
            &mut agent,
            json!({"nonce":hit["firewall_policy"]["nonce"], "sent":5,
            "result":{"state":"unchanged"},"proof":proof}),
        )
        .await;
        assert_eq!(result.await.unwrap().body, sensitive);

        let (mut agent, redacted, result) = test
            .conditional_request(agent, &test.admin.token, false, false)
            .await;
        assert!(
            redacted["firewall_policy_conditional"]
                .get("with_destinations")
                .is_none()
        );
        respond(
            &mut agent,
            json!({"nonce":redacted["firewall_policy"]["nonce"], "sent":6,
            "result":{"state":"unchanged"},"proof":proof}),
        )
        .await;
        assert_eq!(result.await.unwrap().body, initial.body);
        drop(agent);

        let other = Agent::connect(&test.hub, Some(&test.identity), test.hub.pin())
            .await
            .unwrap();
        let (mut agent, reconnected, result) = test
            .conditional_request(other, &test.admin.token, false, false)
            .await;
        assert_eq!(reconnected["firewall_policy_conditional"], json!({}));
        full["nonce"] = reconnected["firewall_policy"]["nonce"].clone();
        respond(&mut agent, full).await;
        assert_eq!(result.await.unwrap().body, initial.body);
    }

    #[tokio::test]
    async fn firewall_status_http_reuses_only_with_live_proof_for_the_same_session() {
        let (test, agent) = LiveFirewallTest::start(ReadKind::Status).await;
        let token = &test.admin.token;
        let other = crate::helpers::testing::sign_in(&test.auth, "admin").await;
        let proof = json!({
            "device":"fixture-daemon","grant_generation":"grant:1","status_revision":"e:status:1:false",
            "cache":{"enabled":true,"generation":"cache:1","status_ttl_seconds":30,
                "rules_ttl_seconds":0,"activity_ttl_seconds":0,"max_memory_mb":1}
        });
        let (mut agent, initial, result) =
            test.conditional_request(agent, token, false, false).await;
        assert_eq!(initial["firewall_status_conditional"], json!({}));
        let mut full = test.reply(initial["firewall_status"]["nonce"].clone());
        full["cache_proof"] = proof.clone();
        assert_eq!(
            agent.post(paths::FIREWALL_STATUS, &full).await.status,
            StatusCode::NO_CONTENT
        );
        let initial = result.await.unwrap();
        assert_eq!(initial.body["data"]["state"], "available");
        assert_eq!(initial.headers[CACHE_CONTROL], "no-store");
        assert!(initial.body["data"].get("cache_proof").is_none());

        let (mut agent, hit, result) = test.conditional_request(agent, token, false, false).await;
        assert_eq!(hit["firewall_status_conditional"]["known"], proof);
        let unchanged = json!({
            "nonce":hit["firewall_status"]["nonce"],"sent":3,
            "result":{"state":"unchanged"},"cache_proof":proof
        });
        assert_eq!(
            agent.post(paths::FIREWALL_STATUS, &unchanged).await.status,
            StatusCode::NO_CONTENT
        );
        assert_eq!(result.await.unwrap().body, initial.body);

        let (mut agent, different, result) = test
            .conditional_request(agent, &other.token, false, false)
            .await;
        assert_eq!(different["firewall_status_conditional"], json!({}));
        full["nonce"] = different["firewall_status"]["nonce"].clone();
        assert_eq!(
            agent.post(paths::FIREWALL_STATUS, &full).await.status,
            StatusCode::NO_CONTENT
        );
        assert_eq!(result.await.unwrap().body, initial.body);

        let (mut agent, forced, result) = test.conditional_request(agent, token, true, false).await;
        assert_eq!(forced["firewall_status_conditional"], json!({}));
        let plain = test.reply(forced["firewall_status"]["nonce"].clone());
        assert_eq!(
            agent.post(paths::FIREWALL_STATUS, &plain).await.status,
            StatusCode::NO_CONTENT
        );
        assert_eq!(result.await.unwrap().body, initial.body);

        let (mut agent, disabled, result) =
            test.conditional_request(agent, token, false, false).await;
        assert_eq!(disabled["firewall_status_conditional"], json!({}));
        let plain = test.reply(disabled["firewall_status"]["nonce"].clone());
        assert_eq!(
            agent.post(paths::FIREWALL_STATUS, &plain).await.status,
            StatusCode::NO_CONTENT
        );
        assert_eq!(result.await.unwrap().body, initial.body);
    }

    #[tokio::test]
    async fn firewall_status_stays_live_without_a_candidate_in_valkey_mode() {
        let mut config = crate::helpers::testing::config();
        config.firewall_cache = crate::FirewallCacheConfig::Valkey(None);
        let (test, mut agent) = LiveFirewallTest::start_with_config(ReadKind::Status, config).await;
        for _ in 0..2 {
            let (mut current, offer, result) = test
                .conditional_request(agent, &test.admin.token, false, false)
                .await;
            assert_eq!(offer["firewall_status_conditional"], json!({}));
            let mut full = test.reply(offer["firewall_status"]["nonce"].clone());
            full["cache_proof"] = json!({
                "device":"fixture-daemon","grant_generation":"grant:1","status_revision":"e:status:1:false",
                "cache":{"enabled":true,"generation":"cache:1","status_ttl_seconds":30,
                    "rules_ttl_seconds":0,"activity_ttl_seconds":0,"max_memory_mb":1}
            });
            assert_eq!(
                current.post(paths::FIREWALL_STATUS, &full).await.status,
                StatusCode::NO_CONTENT
            );
            let answer = result.await.unwrap();
            assert_eq!(answer.status, StatusCode::OK);
            assert_eq!(answer.body["data"]["state"], "available");
            agent = current;
        }
    }

    #[tokio::test]
    async fn firewall_status_reuses_verified_valkey_only_after_fresh_agent_proof() {
        check_live_valkey_status(None).await;
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn firewall_status_crosses_workers_only_through_the_live_poll_owner() {
        use crate::helpers::firewall_worker::tests::TestSocket;

        let socket = TestSocket::new().unwrap();
        check_live_valkey_status(Some(socket.path())).await;
    }

    async fn check_live_valkey_status(socket: Option<&std::path::Path>) {
        use crate::helpers::testing;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let endpoint =
            crate::FirewallValkeyUrl::parse(&format!("redis://headquarter:disposable@{address}/0"))
                .unwrap();
        let mut config = testing::config();
        config.firewall_cache = crate::FirewallCacheConfig::Valkey(Some(endpoint));
        let (stored, acknowledged) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve_status_cache_fixture(listener, stored));

        if let Some(socket) = socket {
            config.firewall_worker = crate::FirewallWorker::Owner(socket.to_owned());
        }
        let (mut test, agent) = LiveFirewallTest::start_with_config(ReadKind::Status, config).await;
        let owner = match socket {
            Some(socket) => Some(start_firewall_forwarder(&mut test, socket).await),
            None => None,
        };
        let (agent, full) = check_status_cache_hit(&test, agent, acknowledged).await;
        let token = &test.admin.token;
        let (mut agent, miss, browser) = test.conditional_request(agent, token, false, false).await;
        assert_eq!(miss["firewall_status_conditional"], json!({}));
        let plain = test.reply(miss["firewall_status"]["nonce"].clone());
        assert_eq!(
            agent.post(paths::FIREWALL_STATUS, &plain).await.status,
            StatusCode::NO_CONTENT
        );
        assert_eq!(browser.await.unwrap().body, full);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        if let Some(owner) = owner {
            check_forwarder_session_and_shutdown(&test, agent, owner).await;
        }
    }

    async fn check_status_cache_hit(
        test: &LiveFirewallTest,
        agent: Agent,
        acknowledged: tokio::sync::oneshot::Receiver<()>,
    ) -> (Agent, Value) {
        let token = &test.admin.token;
        let (mut agent, first, browser) =
            test.conditional_request(agent, token, false, false).await;
        assert_eq!(first["firewall_status_conditional"], json!({}));
        let proof = json!({
            "device":"fixture-daemon","grant_generation":"grant:1","status_revision":"e:status:1:false",
            "cache":{"enabled":true,"generation":"cache:1","status_ttl_seconds":30,
                "rules_ttl_seconds":0,"activity_ttl_seconds":0,"max_memory_mb":1}
        });
        let mut fresh = test.reply(first["firewall_status"]["nonce"].clone());
        fresh["cache_proof"] = proof.clone();
        assert_eq!(
            agent.post(paths::FIREWALL_STATUS, &fresh).await.status,
            StatusCode::NO_CONTENT
        );
        let full = browser.await.unwrap();
        assert_eq!(full.body["data"]["state"], "available");
        tokio::time::timeout(Duration::from_secs(2), acknowledged)
            .await
            .unwrap()
            .unwrap();

        let (mut agent, hit, browser) = test.conditional_request(agent, token, false, false).await;
        assert_eq!(hit["firewall_status_conditional"]["known"], proof);
        assert!(!browser.is_finished());
        let reply = json!({
            "nonce":hit["firewall_status"]["nonce"], "sent":4,
            "result":{"state":"unchanged"}, "cache_proof":proof
        });
        assert_eq!(
            agent.post(paths::FIREWALL_STATUS, &reply).await.status,
            StatusCode::NO_CONTENT
        );
        let reused = browser.await.unwrap();
        assert_eq!(reused.body, full.body);
        assert_eq!(reused.headers[CACHE_CONTROL], "no-store");
        (agent, full.body)
    }

    async fn serve_status_cache_fixture(
        listener: TcpListener,
        stored: tokio::sync::oneshot::Sender<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use crate::helpers::firewall_cache::tests::{admit, bulk, command, info};

        let info = info();
        let mut socket = admit(&listener, &info).await;
        let put = command(&mut socket).await;
        assert_eq!(put[0], "PSETEX");
        assert!(put[1].starts_with("hq:firewall:"));
        assert!(put[2].parse::<u64>().unwrap() <= 30_000);
        socket.write_all(b"+OK\r\n").await.unwrap();
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        stored.send(()).unwrap();
        drop(socket);

        let mut socket = admit(&listener, &info).await;
        assert_eq!(command(&mut socket).await, ["GET", &put[1]]);
        let mut response = String::new();
        bulk(&mut response, &put[3]);
        socket.write_all(response.as_bytes()).await.unwrap();
        drop(socket);

        let mut socket = admit(&listener, &info).await;
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        drop(socket);

        let mut socket = admit(&listener, &info).await;
        assert_eq!(command(&mut socket).await, ["GET", &put[1]]);
        socket.write_all(b"$-1\r\n").await.unwrap();
        drop(socket);

        let mut socket = admit(&listener, &info).await;
        assert_eq!(command(&mut socket).await, ["UNLINK", &put[1]]);
        socket.write_all(b":1\r\n").await.unwrap();
    }

    async fn start_firewall_forwarder(
        test: &mut LiveFirewallTest,
        socket: &std::path::Path,
    ) -> tokio::task::JoinHandle<()> {
        start_firewall_forwarder_config(test, socket, crate::helpers::testing::config()).await
    }

    async fn start_firewall_forwarder_config(
        test: &mut LiveFirewallTest,
        socket: &std::path::Path,
        mut config: crate::AppConfig,
    ) -> tokio::task::JoinHandle<()> {
        use crate::helpers::{firewall_worker, testing};

        let owner = firewall_worker::start_owner(socket, test.app.clone())
            .await
            .unwrap();
        config.firewall_worker = crate::FirewallWorker::Forwarder(socket.to_owned());
        let mut services = testing::services();
        services.devices = test.hub.devices.clone();
        services.telemetry = TelemetryService::new(
            test.hub.repository.clone(),
            test.hub.repository.clone(),
            test.hub.clock.clone(),
            1,
        );
        test.app = testing::with_services_and_polls(
            config,
            test.auth.clone(),
            services,
            Arc::new(Polls::with_clock(test.hub.clock.clone())),
        );

        let denied = testing::send(test.app.clone(), test.browser_request("invalid")).await;
        assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
        let write = Request::delete(format!("/api/v1/devices/{}", test.id))
            .header(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {}", test.admin.token),
            )
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(
            testing::send(test.app.clone(), write).await.status,
            StatusCode::NOT_FOUND
        );
        owner
    }

    async fn check_forwarder_session_and_shutdown(
        test: &LiveFirewallTest,
        agent: Agent,
        owner: tokio::task::JoinHandle<()>,
    ) {
        use crate::helpers::testing;

        let other = testing::account(
            &test.auth,
            &test.admin,
            "status_forwarder_admin",
            rsauth::Role::Administrator,
        )
        .await;
        let (mut agent, pending, browser) = test
            .conditional_request(agent, &test.admin.token, false, false)
            .await;
        let principal = test.auth.service().verify(&test.admin.token).await.unwrap();
        test.auth
            .sessions()
            .unwrap()
            .logout(&principal)
            .await
            .unwrap();
        let reply = test.reply(pending["firewall_status"]["nonce"].clone());
        assert_eq!(
            agent.post(paths::FIREWALL_STATUS, &reply).await.status,
            StatusCode::NO_CONTENT
        );
        assert_eq!(browser.await.unwrap().body["data"]["state"], "unavailable");

        owner.abort();
        assert!(owner.await.unwrap_err().is_cancelled());
        let unavailable = testing::send(test.app.clone(), test.browser_request(&other.token)).await;
        assert_eq!(unavailable.headers[CACHE_CONTROL], "no-store");
        assert_eq!(unavailable.body["data"]["state"], "unavailable");
    }

    #[tokio::test]
    async fn firewall_policy_valkey_requires_live_proof_and_the_same_instance() {
        check_live_valkey_policy(None).await;
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn firewall_redacted_policy_crosses_workers_with_current_grant_and_live_proof() {
        use crate::helpers::firewall_worker::tests::TestSocket;

        let socket = TestSocket::new().unwrap();
        check_live_valkey_policy(Some(socket.path())).await;
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn forwarded_live_firewall_timeouts_differ_from_owner_outages() {
        use crate::helpers::{firewall_worker::tests::TestSocket, testing};

        let check = async |kind| {
            let socket = TestSocket::new().unwrap();
            let (mut test, agent) = LiveFirewallTest::start(kind).await;
            let owner = start_firewall_forwarder(&mut test, socket.path()).await;

            let (_agent, _offer, response) = test.request(agent).await;
            let response = response.await.unwrap();
            assert_eq!(response.status, StatusCode::OK);
            assert_eq!(response.headers[CACHE_CONTROL], "no-store");
            assert_eq!(response.body["data"], json!({ "state": "timedOut" }));

            owner.abort();
            assert!(owner.await.unwrap_err().is_cancelled());
            let response =
                testing::send(test.app.clone(), test.browser_request(&test.admin.token)).await;
            assert_eq!(response.status, StatusCode::OK);
            assert_eq!(response.body["data"], json!({ "state": "unavailable" }));
        };
        tokio::join!(check(ReadKind::Status), check(ReadKind::Policy));
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn forwarded_policy_expires_while_leaving_the_owner() {
        use crate::helpers::firewall_worker::tests::TestSocket;

        let socket = TestSocket::new().unwrap();
        let (mut test, agent) = LiveFirewallTest::start(ReadKind::Policy).await;
        let (reader, _) = grant_cached_policy_read(&test).await;
        let clock = test.hub.clock.clone();
        test.app = test.app.layer(from_fn(
            move |request: Request<axum::body::Body>, next: Next| {
                let clock = clock.clone();
                async move {
                    let (parts, body) = next.run(request).await.into_parts();
                    let bytes = axum::body::to_bytes(body, 4096).await.unwrap();
                    let snapshot: Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(snapshot["data"]["state"], "available");
                    clock.advance(jiff::SignedDuration::from_secs(3));
                    axum::response::Response::from_parts(parts, axum::body::Body::from(bytes))
                }
            },
        ));
        let owner = start_firewall_forwarder(&mut test, socket.path()).await;

        let (mut agent, offer, browser) = test
            .conditional_request(agent, &reader.token, false, false)
            .await;
        post_policy(
            &mut agent,
            test.reply(offer["firewall_policy"]["nonce"].clone()),
        )
        .await;
        assert_eq!(browser.await.unwrap().body["data"]["state"], "unavailable");
        owner.abort();
        assert!(owner.await.unwrap_err().is_cancelled());
    }

    async fn check_live_valkey_policy(socket: Option<&std::path::Path>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let endpoint =
            crate::FirewallValkeyUrl::parse(&format!("redis://headquarter:disposable@{address}/0"))
                .unwrap();
        let mut config = crate::helpers::testing::config();
        config.firewall_cache = crate::FirewallCacheConfig::Valkey(Some(endpoint));
        let (stored, acknowledged) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve_policy_cache_fixture(listener, stored));

        if let Some(socket) = socket {
            config.firewall_worker = crate::FirewallWorker::Owner(socket.to_owned());
        }

        let (mut test, agent) = LiveFirewallTest::start_with_config(ReadKind::Policy, config).await;
        let (reader, revision) = grant_cached_policy_read(&test).await;
        let owner = match socket {
            Some(socket) => {
                let app = test.app.clone();
                let task = start_firewall_forwarder(&mut test, socket).await;
                Some((app, task))
            }
            None => None,
        };
        let token = &reader.token;
        let proof = json!({"version":1,"stamp":{
            "device":"fixture-daemon","grant_generation":"grant:1",
            "cache":{"enabled":true,"generation":"cache:1","status_ttl_seconds":30,
                "rules_ttl_seconds":30,"activity_ttl_seconds":30,"max_memory_mb":1},
            "revisions":{"rules_revision":"r:1","status_revision":"e:status:1:false","inventory_revision":null}
        }});
        let (mut agent, first, browser) =
            test.conditional_request(agent, token, false, false).await;
        assert_eq!(first["firewall_policy_conditional"], json!({}));
        let mut full = test.reply(first["firewall_policy"]["nonce"].clone());
        full["proof"] = proof.clone();
        post_policy(&mut agent, full.clone()).await;
        let initial = browser.await.unwrap();
        assert_eq!(initial.body["data"]["state"], "available");
        tokio::time::timeout(Duration::from_secs(2), acknowledged)
            .await
            .unwrap()
            .unwrap();

        let agent = if let Some((app, _)) = &owner {
            let mut request = test.browser_request(token);
            *request.uri_mut() = format!("{}?withDestinations=true", request.uri())
                .parse()
                .unwrap();
            let refused = crate::helpers::testing::send(test.app.clone(), request).await;
            assert_eq!(refused.status, StatusCode::FORBIDDEN);
            assert!(refused.body.get("data").is_none());
            let forwarder = std::mem::replace(&mut test.app, app.clone());
            let agent = check_policy_destinations(&test, agent, token, full).await;
            test.app = forwarder;
            agent
        } else {
            check_policy_destinations(&test, agent, token, full).await
        };

        let agent =
            check_forwardable_policy_cache(&test, agent, token, &proof, &initial.body).await;
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        if let Some((_, owner)) = owner {
            check_forwarder_policy_revocation(&test, agent, reader, revision).await;
            owner.abort();
            assert!(owner.await.unwrap_err().is_cancelled());
        }
    }

    async fn check_forwardable_policy_cache(
        test: &LiveFirewallTest,
        mut agent: Agent,
        token: &str,
        proof: &Value,
        initial: &Value,
    ) -> Agent {
        for restarted in [false, true] {
            let (mut caller, hit, browser) =
                test.conditional_request(agent, token, false, false).await;
            assert_eq!(hit["firewall_policy_conditional"]["known"], proof["stamp"]);
            assert!(!browser.is_finished());
            post_policy(
                &mut caller,
                json!({"nonce":hit["firewall_policy"]["nonce"],"sent":4,
                "result":{"state":"unchanged"},"proof":proof}),
            )
            .await;
            let reused = browser.await.unwrap();
            assert_eq!(reused.headers[CACHE_CONTROL], "no-store");
            if restarted {
                assert_eq!(reused.body["data"]["state"], "unavailable");
            } else {
                assert_eq!(&reused.body, initial);
            }
            agent = caller;
        }

        let (mut agent, miss, browser) = test.conditional_request(agent, token, false, false).await;
        assert_eq!(miss["firewall_policy_conditional"], json!({}));
        post_policy(
            &mut agent,
            test.reply(miss["firewall_policy"]["nonce"].clone()),
        )
        .await;
        assert_eq!(&browser.await.unwrap().body, initial);
        agent
    }

    async fn check_policy_destinations(
        test: &LiveFirewallTest,
        agent: Agent,
        token: &str,
        full: Value,
    ) -> Agent {
        let (mut agent, destinations, browser) =
            test.conditional_request(agent, token, false, true).await;
        assert_eq!(
            destinations["firewall_policy_conditional"],
            json!({"with_destinations":true})
        );
        let mut sensitive = full;
        sensitive["nonce"] = destinations["firewall_policy"]["nonce"].clone();
        sensitive["result"]["snapshot"]["with_destinations"] = json!(true);
        sensitive["result"]["snapshot"]["rules"][0]["destinations"] = json!({"saved_sites":[]});
        post_policy(&mut agent, sensitive).await;
        assert_eq!(
            browser.await.unwrap().body["data"]["policy"]["withDestinations"],
            true
        );
        agent
    }

    async fn post_policy(agent: &mut Agent, reply: Value) {
        assert_eq!(
            agent.post(paths::FIREWALL_POLICY, &reply).await.status,
            StatusCode::NO_CONTENT
        );
    }

    async fn grant_cached_policy_read(
        test: &LiveFirewallTest,
    ) -> (crate::helpers::testing::Account, i64) {
        use headquarter_core::{Clock, FirewallReadGrantInput, FirewallReadScope};

        let reader = crate::helpers::testing::account(
            &test.auth,
            &test.admin,
            "valkey_policy_reader",
            rsauth::Role::Administrator,
        )
        .await;
        let revision = test
            .hub
            .devices
            .set_firewall_read_grant(
                &Caller::Account {
                    id: test.admin.id,
                    level: Level::Administrator,
                },
                test.id,
                0,
                FirewallReadGrantInput {
                    grantee: reader.id,
                    scope: FirewallReadScope {
                        policy: true,
                        activity: false,
                        destinations: false,
                        policy_destinations: true,
                        management: false,
                    },
                    expires_at: Some(
                        test.hub.clock.now() + jiff::SignedDuration::from_millis(2500),
                    ),
                },
            )
            .await
            .unwrap();
        (reader, revision)
    }

    async fn check_forwarder_policy_revocation(
        test: &LiveFirewallTest,
        agent: Agent,
        reader: crate::helpers::testing::Account,
        revision: i64,
    ) {
        let (mut agent, read, browser) = test
            .conditional_request(agent, &reader.token, true, false)
            .await;
        assert_eq!(read["firewall_policy_conditional"], json!({}));
        test.hub
            .devices
            .revoke_firewall_read_grant(
                &Caller::Account {
                    id: test.admin.id,
                    level: Level::Administrator,
                },
                test.id,
                revision,
                reader.id,
            )
            .await
            .unwrap();
        post_policy(
            &mut agent,
            test.reply(read["firewall_policy"]["nonce"].clone()),
        )
        .await;
        assert_eq!(browser.await.unwrap().body["data"]["state"], "unavailable");
        let revoked =
            crate::helpers::testing::send(test.app.clone(), test.browser_request(&reader.token))
                .await;
        assert_eq!(revoked.status, StatusCode::FORBIDDEN);
    }

    async fn serve_policy_cache_fixture(
        listener: TcpListener,
        stored: tokio::sync::oneshot::Sender<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use crate::helpers::firewall_cache::tests::{admit, bulk, command, info};

        let info = info();
        let restarted = info
            .lines()
            .find_map(|line| line.strip_prefix("run_id:"))
            .map(|run_id| info.replace(run_id, &"f".repeat(40)))
            .unwrap();
        let mut socket = admit(&listener, &info).await;
        let put = command(&mut socket).await;
        assert_eq!(put[0], "PSETEX");
        assert!(put[1].starts_with("hq:firewall:"));
        assert!(put[2].parse::<u64>().unwrap() <= 2_500);
        let payload: Value = serde_json::from_str(&put[3]).unwrap();
        assert!(payload.get("with_destinations").is_none());
        assert!(payload["rules"][0].get("destinations").is_none());
        socket.write_all(b"+OK\r\n").await.unwrap();
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        drop(socket);
        stored.send(()).unwrap();

        for admitted in [&info, &restarted] {
            let mut socket = admit(&listener, &info).await;
            assert_eq!(command(&mut socket).await, ["GET", &put[1]]);
            let mut response = String::new();
            bulk(&mut response, &put[3]);
            socket.write_all(response.as_bytes()).await.unwrap();
            drop(socket);

            let mut socket = admit(&listener, admitted).await;
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        }

        // Retirement checks the instance before trying to remove the old key.
        let mut socket = admit(&listener, &restarted).await;
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn firewall_policy_http_coalesces_the_same_session_and_keeps_refresh_separate() {
        let (test, agent) = LiveFirewallTest::start(ReadKind::Policy).await;
        let (mut agent, nonce, leader) = test.request(agent).await;
        let follower = tokio::spawn(crate::helpers::testing::send(
            test.app.clone(),
            test.browser_request(&test.admin.token),
        ));
        tokio::time::timeout(Duration::from_secs(1), async {
            while test.hub.polls.firewall.readers(test.id) != 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("second browser request joined the outstanding device offer");

        let mut refresh = test.browser_request(&test.admin.token);
        *refresh.uri_mut() = format!("/api/v1/devices/{}/firewall/policy?refresh=true", test.id)
            .parse()
            .unwrap();
        let busy = tokio::time::timeout(
            Duration::from_secs(1),
            crate::helpers::testing::send(test.app.clone(), refresh),
        )
        .await
        .expect("a different refresh choice neither joined nor got another offer");
        assert_eq!(busy.body["data"]["state"], "unavailable");

        assert_eq!(
            agent.post(test.callback(), &test.reply(nonce)).await.status,
            StatusCode::NO_CONTENT
        );
        let first = leader.await.unwrap();
        let second = follower.await.unwrap();
        for answer in [&first, &second] {
            assert_eq!(answer.status, StatusCode::OK);
            assert_eq!(answer.headers[CACHE_CONTROL], "no-store");
            assert_eq!(answer.body["data"]["state"], "available");
        }
        assert_eq!(first.body, second.body);
        assert_eq!(test.hub.polls.firewall.readers(test.id), 0);
    }

    #[tokio::test]
    async fn live_firewall_policy_requires_the_owner_admin_and_originating_connection() {
        use crate::helpers::testing;

        let (test, agent) = LiveFirewallTest::start(ReadKind::Policy).await;
        let other = testing::account(
            &test.auth,
            &test.admin,
            "other_admin",
            rsauth::Role::Administrator,
        )
        .await;
        let refused = testing::send(test.app.clone(), test.browser_request(&other.token)).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert!(refused.body.get("data").is_none());
        let agent = test.successful_read(agent).await;
        let (mut agent, nonce, result) = test.request(agent).await;
        test.hub
            .devices
            .update(
                &test.hub.admin,
                test.id,
                headquarter_core::DeviceUpdate {
                    owner: Some(other.id),
                    name: None,
                    read_only: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            agent.post(test.callback(), &test.reply(nonce)).await.status,
            StatusCode::NO_CONTENT
        );
        let refused = result.await.unwrap();
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert!(refused.body.get("data").is_none());
    }

    #[tokio::test]
    async fn policy_preview_requires_management_and_its_originating_tls_connection() {
        use crate::helpers::testing;

        let (test, mut agent) = LiveFirewallTest::start(ReadKind::PolicyPreview).await;
        let other = testing::account(
            &test.auth,
            &test.admin,
            "preview_other",
            rsauth::Role::Administrator,
        )
        .await;
        let mut wrong_connection = Agent::connect(&test.hub, Some(&test.identity), test.hub.pin())
            .await
            .unwrap();
        let query = json!({
            "target": {"kind": "application", "id": "/opt/preview"},
            "expected_revision": "fixture:rules:1", "expected_incarnation": null,
            "rule": {"mode": "block", "sites": []}
        });
        let request = |token: &str, body: &Value| {
            Request::post(format!(
                "/api/v1/devices/{}/firewall/policy/preview",
                test.id
            ))
            .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
            .header(CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap()
        };
        let refused = testing::send(test.app.clone(), request(&other.token, &query)).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert!(refused.body.get("data").is_none());

        let secret = "private-preview-value-marker";
        let mut malformed = query.clone();
        malformed["rule"]["mode"] = json!(secret);
        let rejected =
            testing::send(test.app.clone(), request(&test.admin.token, &malformed)).await;
        assert_eq!(rejected.status, StatusCode::BAD_REQUEST);
        assert_eq!(rejected.body["code"], "VALIDATION_ERROR");
        assert!(!rejected.body.to_string().contains(secret));

        let settings = test.settings;
        let waiting = tokio::spawn(async move {
            let answer = agent
                .post(
                    paths::POLL,
                    &json!({"settings":settings,"firewall_policy_preview":true,"sent":2}),
                )
                .await;
            (agent, answer)
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while !test.hub.polls.firewall.is_held(test.id) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let browser = tokio::spawn(testing::send(
            test.app.clone(),
            request(&test.admin.token, &query),
        ));
        let (mut agent, offered) = waiting.await.unwrap();
        assert_eq!(offered.status, StatusCode::OK);
        assert_eq!(offered.headers[CACHE_CONTROL], "no-store");
        assert_eq!(offered.body["firewall_policy_preview"]["preview"], query);
        let nonce = offered.body["firewall_policy_preview"]["read"]["nonce"].clone();
        assert!(nonce.is_string());
        let forged = json!({"nonce":nonce,"sent":3,"result":{"state":"available","preview":{"can_activate":true}}});
        assert_eq!(
            wrong_connection.post(test.callback(), &forged).await.status,
            StatusCode::NO_CONTENT
        );
        let stale = json!({"nonce":nonce,"sent":4,"result":{"state":"stale_revision"}});
        assert_eq!(
            agent.post(test.callback(), &stale).await.status,
            StatusCode::NO_CONTENT
        );
        let answer = browser.await.unwrap();
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(answer.headers[CACHE_CONTROL], "no-store");
        assert_eq!(answer.body["data"], json!({"state":"stale_revision"}));
    }

    fn enroll(token: &Token) -> Value {
        json!({
            "token": token.id.to_string(),
            "secret": token.secret.to_string(),
            "platform": "openwrt",
            "hostname": "OpenWrt",
            "agent": "0.1.0",
            "supported": ["hosts.entries"],
            "policy": {
                "read_only": false,
                "fields": ["health.cpu", "router.hosts"],
                "unavailable": [],
                "capabilities": ["hosts.entries"],
            },
            "sent": 1,
        })
    }

    fn report(field: &str, value: Value) -> Value {
        json!({ "samples": [{ "time": 1, "values": { field: value } }], "sent": 2 })
    }

    fn poll(settings: u64) -> Value {
        json!({ "settings": settings, "sent": 3 })
    }

    fn device_id(response: &Response) -> Uuid {
        response.body["device"]
            .as_str()
            .expect("device id")
            .parse()
            .expect("uuid")
    }

    #[tokio::test]
    async fn release_body_fetches_only_the_next_chunk_and_aborts_on_replacement() {
        use headquarter_core::{Release, ReleaseRepository};
        use headquarter_protocol::{Artifact, Manifest, Package};

        let repository = Arc::new(MemoryDevices::default());
        let service = ReleaseService::new(
            repository.clone(),
            Arc::new(FixedClock::new()),
            Keys::builtin(),
        );
        let device = headquarter_core::testing::device(Platform::Linux);
        let request = Download {
            version: "0.2.0".to_owned(),
            file: "agent.tar.gz".to_owned(),
            sent: 1,
        };
        let bytes = vec![1; 512 * 1024 + 1];
        let manifest = Manifest {
            name: "headquarter-agent".to_owned(),
            version: request.version.clone(),
            artifacts: vec![Artifact {
                file: request.file.clone(),
                kind: Package::Tarball,
                isa: "x86_64".to_owned(),
                arch: None,
                target: "x86_64-unknown-linux-musl".to_owned(),
                sha256: "0".repeat(64),
                size: u64::try_from(bytes.len()).expect("size"),
            }],
        };
        let mut release = Release {
            raw: serde_json::to_vec(&manifest).expect("manifest"),
            manifest,
            signature: "signature".to_owned(),
            files: [request.file.clone()].into(),
            imported: device.created_at,
        };
        let files = [(request.file.clone(), bytes)];
        repository
            .insert_release(&release, &files)
            .await
            .expect("fixture");
        let open = async || {
            let download = service.download(&device, &request).await.expect("approved");
            release_response(download).await.expect("response")
        };
        let response = open().await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_TYPE], "application/octet-stream");
        assert_eq!(
            response.headers()[CONTENT_LENGTH],
            files[0].1.len().to_string()
        );
        assert_eq!(
            response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes(),
            files[0].1
        );

        let mut body = open().await.into_body();
        let first = body
            .frame()
            .await
            .expect("first")
            .expect("data")
            .into_data()
            .expect("chunk");
        assert!(first.len() < files[0].1.len());
        release.raw.push(b' ');
        repository
            .insert_release(&release, &files)
            .await
            .expect("replace");
        assert!(body.frame().await.expect("next frame").is_err());
    }

    /// Bodies no agent sends: not JSON, the wrong shape, and numbers and names at their ends.
    fn broken() -> Vec<(Vec<u8>, bool)> {
        let most = u64::MAX;
        let long = "x".repeat(10_000);
        let shaped = [
            json!(null),
            json!([]),
            json!(1),
            json!({}),
            json!({ "settings": most, "sent": most }),
            json!({ "settings": -1, "sent": "soon" }),
            json!({ "samples": [{ "time": most, "values": { "health.cpu": 1e308 } }], "sent": most }),
            json!({ "samples": [{ "time": 0, "values": { "health.cpu": long, "": [] } }], "sent": 0 }),
            json!({ "lines": [{ "time": most, "level": "error", "source": long, "name": long,
                "message": "\u{0}" }], "sent": most }),
            json!({ "supported": [long], "unavailable": [long], "policy": { "fields": [long] },
                "sent": most }),
            json!({ "results": [{ "id": "00000000-0000-0000-0000-000000000000",
                "outcome": "applied", "reason": long }], "sent": most }),
            json!({ "token": long, "secret": long, "platform": long, "hostname": long }),
            json!({ "key": long, "version": long }),
        ];
        let mut bodies: Vec<(Vec<u8>, bool)> = shaped
            .iter()
            .map(|body| (body.to_string().into_bytes(), false))
            .collect();
        bodies.extend([
            (Vec::new(), false),
            (b"{".to_vec(), false),
            (vec![0xff, 0xfe, 0x00], false),
            ("[".repeat(100_000).into_bytes(), false),
            (b"not gzip".to_vec(), true),
        ]);
        bodies
    }

    /// Nothing an enrolled device sends is the hub's own failure.
    #[tokio::test]
    async fn broken_requests_are_refused_and_never_fail_the_hub() {
        for path in [
            paths::ENROLL,
            paths::POLL,
            paths::SETTINGS,
            paths::CAPABILITIES,
            paths::REPORTS,
            paths::LOGS,
            paths::RESULTS,
            paths::ROTATE,
            paths::UPDATE,
        ] {
            let hub = start(Network::PRIVATE).await;
            let identity = Identity::new();
            let mut agent = Agent::connect(&hub, Some(&identity), hub.pin())
                .await
                .expect("connected");
            let token = hub.token().await;
            let enrolled = agent.post(paths::ENROLL, &enroll(&token)).await;
            let id = device_id(&enrolled);
            hub.devices.approve(&hub.admin, id).await.expect("approved");
            for (body, gzip) in broken() {
                let request = || json_request(path, body.clone(), gzip);
                let response = match agent.send(request()).await {
                    Ok(response) => response,
                    // The hub closed the connection after the last refusal.
                    Err(_) => {
                        agent = Agent::connect(&hub, Some(&identity), hub.pin())
                            .await
                            .expect("connected again");
                        agent.send(request()).await.expect("response")
                    }
                };
                assert!(
                    !response.status.is_server_error(),
                    "{path} {} {}: {:.200}",
                    response.status,
                    response.body,
                    String::from_utf8_lossy(&body)
                );
            }
        }
    }

    /// The issue's acceptance check over real mutual TLS: an enrolled agent sends a heartbeat and
    /// a report; an unknown key and a revoked device are refused.
    #[tokio::test]
    async fn an_agent_enrolls_reports_and_is_revoked() {
        let hub = start(Network::PRIVATE).await;
        let identity = Identity::new();
        let mut agent = Agent::connect(&hub, Some(&identity), hub.pin())
            .await
            .expect("connected");

        let unknown = agent.post(paths::POLL, &poll(1)).await;
        assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
        assert_eq!(unknown.body["code"], "UNAUTHORIZED");
        let mut agent = Agent::connect(&hub, Some(&identity), hub.pin())
            .await
            .expect("connected again");

        let token = hub.token().await;
        let enrolled = agent.post(paths::ENROLL, &enroll(&token)).await;
        assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.body);
        assert_eq!(enrolled.body["state"], "pending");
        assert_eq!(
            enrolled.body["settings"]["pins"],
            json!([hub.pin().to_string()])
        );
        let id = device_id(&enrolled);
        let again = agent.post(paths::ENROLL, &enroll(&token)).await;
        assert_eq!(again.body["code"], "TOKEN_USED");

        // A pending device waits the full wait time, and may not report.
        let pending = agent.post(paths::POLL, &poll(1)).await;
        assert_eq!(pending.status, StatusCode::OK);
        assert_eq!(pending.body["state"], "pending");
        let refused = agent
            .post(paths::REPORTS, &report("health.cpu", json!(12)))
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);

        // Approval wakes the held poll.
        let mut waiting = Agent::connect(&hub, Some(&identity), hub.pin())
            .await
            .expect("connected");
        let held = tokio::spawn(async move { waiting.post(paths::POLL, &poll(1)).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        hub.devices.approve(&hub.admin, id).await.expect("approved");
        hub.polls.wake(id);
        let woken = held.await.expect("poll");
        assert_eq!(woken.body["state"], "active");

        let heartbeat = agent.post(paths::POLL, &poll(1)).await;
        assert_eq!(
            (heartbeat.status, heartbeat.body["commands"].clone()),
            (StatusCode::OK, json!([]))
        );
        let too_large = agent.post(paths::POLL, &poll(u64::MAX)).await;
        assert_eq!(too_large.status, StatusCode::BAD_REQUEST);
        let behind = agent.post(paths::POLL, &poll(0)).await;
        assert_eq!(behind.body["settings"], 1);
        let accepted = agent
            .post(paths::REPORTS, &report("health.cpu", json!(12)))
            .await;
        assert_eq!(accepted.status, StatusCode::NO_CONTENT);
        // The agent's clock is far behind: the sample moves by the offset and is stored.
        let readings = hub.repository.readings(id);
        assert_eq!(
            readings[&FieldId::Cpu].value,
            headquarter_protocol::Value::Number(12.0)
        );
        let ceiling = agent
            .post(paths::REPORTS, &report("health.memory", json!(40)))
            .await;
        assert_eq!(ceiling.status, StatusCode::BAD_REQUEST);
        let settings = agent
            .send(json_request(paths::SETTINGS, Vec::new(), false))
            .await
            .expect("settings");
        assert_eq!(settings.status, StatusCode::OK);
        assert_eq!(settings.body["wait"], 1);
        let capabilities = agent
            .post(
                paths::CAPABILITIES,
                &json!({
                    "agent": "0.1.1",
                    "supported": [],
                    "policy": { "read_only": true, "fields": ["health.cpu"], "unavailable": [], "capabilities": [] },
                    "sent": 4,
                }),
            )
            .await;
        assert_eq!(capabilities.status, StatusCode::NO_CONTENT);

        // Revocation ends a held poll with 403 and refuses every later request.
        let mut waiting = Agent::connect(&hub, Some(&identity), hub.pin())
            .await
            .expect("connected");
        let held = tokio::spawn(async move { waiting.post(paths::POLL, &poll(1)).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        hub.devices.revoke(&hub.admin, id).await.expect("revoked");
        hub.polls.wake(id);
        assert_eq!(held.await.expect("poll").status, StatusCode::FORBIDDEN);
        let revoked = agent.post(paths::POLL, &poll(1)).await;
        assert_eq!(revoked.status, StatusCode::FORBIDDEN);
    }

    /// #36: an active device's log lines from sources both policies allow are stored; a source
    /// outside its own policy refuses the batch.
    #[tokio::test]
    async fn an_agent_sends_logs() {
        let hub = start(Network::PRIVATE).await;
        let identity = Identity::new();
        let mut agent = Agent::connect(&hub, Some(&identity), hub.pin())
            .await
            .expect("connected");
        let token = hub.token().await;
        let mut message = enroll(&token);
        message["policy"]["fields"] = json!(["health.cpu", "logs.logread"]);
        let enrolled = agent.post(paths::ENROLL, &message).await;
        assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.body);
        let id = device_id(&enrolled);
        let line = |source: &str| {
            json!({
                "lines": [{ "time": 3, "level": "error", "source": source, "name": "dnsmasq", "message": "no address" }],
                "dropped": 2,
                "sent": 3,
            })
        };
        let pending = agent.post(paths::LOGS, &line("logread")).await;
        assert_eq!(pending.status, StatusCode::FORBIDDEN);
        hub.devices.approve(&hub.admin, id).await.expect("approved");
        let settings = agent
            .send(json_request(paths::SETTINGS, Vec::new(), false))
            .await
            .expect("settings");
        assert!(
            settings.body["policy"]["fields"]
                .as_array()
                .expect("fields")
                .contains(&json!("logs.logread")),
            "{}",
            settings.body
        );
        let stored = agent.post(paths::LOGS, &line("logread")).await;
        assert_eq!(stored.status, StatusCode::NO_CONTENT);
        let lines = hub.log_store.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].message, "no address");
        assert_eq!(
            lines[1].message,
            "Log lines missing from this device around here: 2"
        );
        let ceiling = agent.post(paths::LOGS, &line("journal")).await;
        assert_eq!(ceiling.status, StatusCode::BAD_REQUEST, "{}", ceiling.body);
    }

    #[tokio::test]
    async fn rotates_the_device_key() {
        let hub = start(Network::PRIVATE).await;
        let old = Identity::new();
        let mut agent = Agent::connect(&hub, Some(&old), hub.pin())
            .await
            .expect("connected");
        let token = hub.token().await;
        let mut body = enroll(&token);
        body["policy"]["fields"] = json!(["health.cpu"]);
        let id = device_id(&agent.post(paths::ENROLL, &body).await);
        hub.devices.approve(&hub.admin, id).await.expect("approved");

        hub.devices
            .rotate_key(&hub.admin, id)
            .await
            .expect("requested");
        let asked = agent.post(paths::POLL, &poll(1)).await;
        assert_eq!(asked.body["rotate"], true);
        let new = Identity::new();
        let rotate = json!({ "key": new.key().to_string(), "sent": 5 });
        assert_eq!(
            agent.post(paths::ROTATE, &rotate).await.status,
            StatusCode::NO_CONTENT
        );

        let mut renewed = Agent::connect(&hub, Some(&new), hub.pin())
            .await
            .expect("connected");
        let switched = renewed.post(paths::POLL, &poll(1)).await;
        assert_eq!(
            (switched.status, switched.body["rotate"].clone()),
            (StatusCode::OK, json!(false))
        );
        let stale = agent.post(paths::POLL, &poll(1)).await;
        assert_eq!(stale.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rotates_the_hub_key() {
        let hub = start(Network::PRIVATE).await;
        let identity = Identity::new();
        let first = hub.pin();
        let mut agent = Agent::connect(&hub, Some(&identity), first)
            .await
            .expect("connected");
        let id = device_id(&agent.post(paths::ENROLL, &enroll(&hub.token().await)).await);

        hub.devices
            .start_hub_rotation(&hub.admin)
            .await
            .expect("started");
        let next = hub.keys.pins().next.expect("next");
        let poll_answer = agent.post(paths::POLL, &poll(1)).await;
        assert_eq!(
            poll_answer.body["settings"], 2,
            "the new pins arrive at once"
        );
        let settings = agent
            .send(json_request(paths::SETTINGS, Vec::new(), false))
            .await
            .expect("settings");
        assert_eq!(
            settings.body["pins"],
            json!([first.to_string(), next.to_string()])
        );

        hub.devices
            .complete_hub_rotation(&hub.admin)
            .await
            .expect("completed");
        assert!(Agent::connect(&hub, Some(&identity), first).await.is_err());
        let mut renewed = Agent::connect(&hub, Some(&identity), next)
            .await
            .expect("new pin");
        let after = renewed.post(paths::POLL, &poll(2)).await;
        assert_eq!(after.status, StatusCode::OK);
        assert_eq!(
            hub.devices
                .get(&hub.admin, id)
                .await
                .expect("device")
                .settings,
            3
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn idle_proxy_prefaces_cannot_displace_a_direct_handshake() {
        use tokio::net::TcpSocket;

        let limits = DeviceLimits {
            strangers: 1,
            stranger_time: Duration::from_secs(2),
            ..DeviceLimits::default()
        };
        let hub = start_listener("127.0.0.0/8", "127.0.0.2/32", limits).await;
        let mut direct = Agent::connect(&hub, Some(&Identity::new()), hub.pin())
            .await
            .expect("direct");
        let proxy = async || {
            let socket = TcpSocket::new_v4().expect("socket");
            socket
                .bind("127.0.0.2:0".parse().expect("address"))
                .expect("loopback alias");
            socket.connect(hub.address).await.expect("proxy")
        };
        let mut idle = proxy().await;
        let mut extra = proxy().await;
        closed(&mut extra).await;

        let response = direct
            .post(paths::ENROLL, &enroll(&hub.token().await))
            .await;
        assert_eq!(response.status, StatusCode::OK);
        let mut next = Agent::connect(&hub, Some(&Identity::new()), hub.pin())
            .await
            .expect("next direct");
        assert_eq!(
            next.post(paths::ENROLL, &enroll(&hub.token().await))
                .await
                .status,
            StatusCode::OK
        );
        closed(&mut idle).await;
    }

    #[tokio::test]
    async fn trusted_proxy_requires_a_source_and_keeps_each_devices_address_and_budget() {
        let limits = DeviceLimits {
            handshakes: 1,
            stranger_time: Duration::from_secs(1),
            ..DeviceLimits::default()
        };
        let mut hub = start_listener("192.0.2.0/24", "127.0.0.1/32", limits).await;
        let mut idle = TcpStream::connect(hub.address).await.expect("connect");
        closed(&mut idle).await;
        assert!(
            Agent::connect(&hub, Some(&Identity::new()), hub.pin())
                .await
                .is_err()
        );

        let header = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c";
        for last in [1, 2] {
            hub.preface = header.to_vec();
            hub.preface.extend([192, 0, 2, last, 192, 0, 2, 10]);
            hub.preface.extend(12345_u16.to_be_bytes());
            hub.preface.extend(3443_u16.to_be_bytes());
            let identity = Identity::new();
            let mut agent = Agent::connect(&hub, Some(&identity), hub.pin())
                .await
                .expect("connected");
            let enrolled = agent.post(paths::ENROLL, &enroll(&hub.token().await)).await;
            assert_eq!(enrolled.status, StatusCode::OK);
            let device = hub
                .devices
                .get(&hub.admin, device_id(&enrolled))
                .await
                .expect("device");
            assert_eq!(device.address, Some(format!("192.0.2.{last}")));
            assert_eq!(device.key, identity.key());
        }
    }

    #[tokio::test]
    async fn enforces_the_transport_rules() {
        let hub = start(Network::PRIVATE).await;
        let identity = Identity::new();
        let mut agent = Agent::connect(&hub, Some(&identity), hub.pin())
            .await
            .expect("connected");

        let mismatch = agent.post("/agent/v2/poll", &poll(1)).await;
        assert_eq!(mismatch.status, StatusCode::UPGRADE_REQUIRED);
        assert_eq!(mismatch.body, json!({ "version": VERSION }));
        assert_eq!(
            agent.post("/agent/v1/other", &poll(1)).await.status,
            StatusCode::NOT_FOUND
        );
        // RSAuth's routes do not exist here.
        assert_eq!(
            agent.post("/api/auth/me", &json!({})).await.status,
            StatusCode::NOT_FOUND
        );

        let large = vec![b' '; BODY_BYTES + 1];
        let response = agent
            .send(json_request(paths::REPORTS, large, false))
            .await
            .expect("response");
        assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
        // The hub closes a connection whose body it did not read.
        let mut agent = Agent::connect(&hub, Some(&identity), hub.pin())
            .await
            .expect("connected");

        // gzip bodies are inflated, up to the limit.
        let id = device_id(&agent.post(paths::ENROLL, &enroll(&hub.token().await)).await);
        hub.devices.approve(&hub.admin, id).await.expect("approved");
        let gzip = |body: &[u8]| {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(body).expect("gzip");
            encoder.finish().expect("gzip")
        };
        let compressed = gzip(report("health.cpu", json!(5)).to_string().as_bytes());
        let response = agent
            .send(json_request(paths::REPORTS, compressed, true))
            .await
            .expect("response");
        assert_eq!(response.status, StatusCode::NO_CONTENT);
        let bomb = gzip(&vec![b' '; INFLATED_BYTES + 1]);
        assert!(bomb.len() < BODY_BYTES);
        let response = agent
            .send(json_request(paths::REPORTS, bomb, true))
            .await
            .expect("response");
        assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
        let mut agent = Agent::connect(&hub, Some(&identity), hub.pin())
            .await
            .expect("connected");

        // The request budget: 60 at once, then 429 with Retry-After.
        let mut last = None;
        for _ in 0..REQUESTS {
            let response = agent
                .send(json_request(paths::SETTINGS, Vec::new(), false))
                .await
                .expect("response");
            last = Some(response);
            if last
                .as_ref()
                .is_some_and(|r| r.status == StatusCode::TOO_MANY_REQUESTS)
            {
                break;
            }
        }
        let limited = last.expect("responses");
        assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.body["code"], "RATE_LIMITED");
        assert!(limited.headers.contains_key(RETRY_AFTER));
    }

    #[tokio::test]
    async fn unknown_keys_spend_their_budget_before_the_database() {
        let limits = DeviceLimits {
            handshakes: 200,
            ..DeviceLimits::default()
        };
        let hub = start_with(Network::PRIVATE, limits).await;
        let identity = Identity::new();
        // A few more than the budget, since it refills while the connections are made.
        let mut statuses = Vec::new();
        while statuses.len() < 2 * REQUESTS as usize {
            let mut agent = Agent::connect(&hub, Some(&identity), hub.pin())
                .await
                .expect("connected");
            statuses.push(agent.post(paths::POLL, &poll(1)).await.status);
            if statuses.last() == Some(&StatusCode::TOO_MANY_REQUESTS) {
                break;
            }
        }
        assert!(
            statuses[..REQUESTS as usize]
                .iter()
                .all(|status| *status == StatusCode::UNAUTHORIZED)
        );
        assert_eq!(statuses.last(), Some(&StatusCode::TOO_MANY_REQUESTS));
    }

    #[tokio::test]
    async fn a_slow_body_times_out() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let hub = start(Network::PRIVATE).await;
        let mut stream = tls(&hub, Some(&Identity::new()), hub.pin())
            .await
            .expect("connected");
        let head = format!(
            "POST {} HTTP/1.1\r\nHost: headquarter\r\nContent-Type: application/json\r\n\
             Content-Length: 100\r\n\r\n{{",
            paths::REPORTS
        );
        stream.write_all(head.as_bytes()).await.expect("sent");
        stream.flush().await.expect("sent");
        // The test hub waits one second, plus the slack.
        let mut answer = vec![0; 64];
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut answer))
            .await
            .expect("answered in time")
            .expect("read");
        let answer = String::from_utf8_lossy(&answer[..read]);
        assert!(answer.starts_with("HTTP/1.1 408"), "{answer}");
    }

    /// Waits until the hub closes `stream`.
    async fn closed(stream: &mut TcpStream) {
        let mut byte = [0];
        tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte))
            .await
            .expect("closed in time")
            .map_or((), |read| assert_eq!(read, 0))
    }

    #[tokio::test]
    async fn strangers_cannot_keep_devices_out() {
        let limits = DeviceLimits {
            handshakes: 1000,
            strangers: 4,
            ..DeviceLimits::default()
        };
        let hub = start_with("127.0.0.0/8", limits).await;
        let identity = Identity::new();
        let mut agent = Agent::connect(&hub, Some(&identity), hub.pin())
            .await
            .expect("connect");
        let token = hub.token().await;
        let enrolled = agent.post(paths::ENROLL, &enroll(&token)).await;
        assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.body);

        // Strangers fill their share and keep it busy; each new one takes the oldest's place.
        let mut strangers = Vec::new();
        for _ in 0..12 {
            strangers.push(TcpStream::connect(hub.address).await.expect("connect"));
        }
        closed(&mut strangers[0]).await;

        // The enrolled connection is not among them, and a new one still gets in.
        let polled = agent.post(paths::POLL, &poll(0)).await;
        assert_eq!(polled.status, StatusCode::OK, "{}", polled.body);
        let mut again = Agent::connect(&hub, Some(&identity), hub.pin())
            .await
            .expect("connect");
        let polled = again.post(paths::POLL, &poll(0)).await;
        assert_eq!(polled.status, StatusCode::OK, "{}", polled.body);
        let new = Identity::new();
        let mut newcomer = Agent::connect(&hub, Some(&new), hub.pin())
            .await
            .expect("connect");
        let enrolled = newcomer
            .post(paths::ENROLL, &enroll(&hub.token().await))
            .await;
        assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.body);
    }

    #[tokio::test]
    async fn a_refused_connection_closes_and_an_idle_stranger_is_dropped() {
        let limits = DeviceLimits {
            stranger_time: Duration::from_millis(500),
            ..DeviceLimits::default()
        };
        let hub = start_with("127.0.0.0/8", limits).await;
        let mut silent = TcpStream::connect(hub.address).await.expect("connect");
        closed(&mut silent).await;

        let mut stranger = Agent::connect(&hub, Some(&Identity::new()), hub.pin())
            .await
            .expect("connect");
        let refused = stranger.post(paths::POLL, &poll(0)).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        assert_eq!(refused.headers[CONNECTION], "close");
    }

    #[tokio::test]
    async fn a_key_holds_only_a_few_connections() {
        let limits = DeviceLimits {
            per_key: 2,
            ..DeviceLimits::default()
        };
        let hub = start_with("127.0.0.0/8", limits).await;
        let identity = Identity::new();
        let mut first = Agent::connect(&hub, Some(&identity), hub.pin())
            .await
            .expect("connect");
        let enrolled = first.post(paths::ENROLL, &enroll(&hub.token().await)).await;
        assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.body);
        let mut held = vec![first];
        for _ in 0..2 {
            let mut next = Agent::connect(&hub, Some(&identity), hub.pin())
                .await
                .expect("connect");
            let polled = next.post(paths::POLL, &poll(0)).await;
            assert_eq!(polled.status, StatusCode::OK, "{}", polled.body);
            held.push(next);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let message = poll(0).to_string().into_bytes();
        let oldest = held[0]
            .send(json_request(paths::POLL, message, false))
            .await;
        assert!(oldest.is_err(), "the oldest connection is closed");
        let polled = held[2].post(paths::POLL, &poll(0)).await;
        assert_eq!(polled.status, StatusCode::OK, "{}", polled.body);
    }

    #[tokio::test]
    async fn refuses_connections_without_a_certificate_or_from_outside() {
        let hub = start(Network::PRIVATE).await;
        // TLS 1.3 clients learn of the refused certificate on their first read.
        let refused = match Agent::connect(&hub, None, hub.pin()).await {
            Err(_) => true,
            Ok(mut agent) => agent
                .send(json_request(
                    paths::POLL,
                    poll(1).to_string().into_bytes(),
                    false,
                ))
                .await
                .is_err(),
        };
        assert!(refused);
        // The wrong pin fails on the agent's side.
        assert!(
            Agent::connect(&hub, Some(&Identity::new()), KeyHash([0; 32]))
                .await
                .is_err()
        );

        let outside = start("10.0.0.0/8").await;
        assert!(
            Agent::connect(&outside, Some(&Identity::new()), outside.pin())
                .await
                .is_err()
        );
    }
}
