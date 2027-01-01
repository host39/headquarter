//! Private Linux worker transport for authorized firewall reads.
//!
//! Provision a dedicated 0700 directory owned by the service UID on a path whose
//! ancestors are writable only by root or that UID. All processes under that UID
//! are trusted. The owner removes its socket when it stops normally. A supervisor
//! can remove a stale socket after confirming its owner stopped.

use headquarter_protocol::firewall_activity::FirewallActivityResult;

use crate::helpers::firewall_reads::ActivityContainer;

#[derive(serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActivityInput {
    /// A one-use receipt from the preceding response, sent in the body to keep it out of URLs.
    #[schema(value_type = Option<String>)]
    pub(crate) receipt: Option<headquarter_protocol::Secret>,
    /// The start, older_page, incremental, or close operation.
    #[schema(value_type = Object)]
    pub(crate) query: headquarter_protocol::firewall_activity::ActivityQuery,
    /// Optional exact binding from a fresh Policy inventory. Repeat it on every continuation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) container: Option<ActivityContainer>,
}

#[derive(serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActivityResponse {
    #[schema(value_type = Option<String>)]
    pub(crate) receipt: Option<headquarter_protocol::Secret>,
    /// A page, incremental changes, closure, or a status such as cursor_reset or unavailable.
    #[schema(value_type = Object)]
    pub(crate) result: ActivityResult,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub(crate) enum ActivityResult {
    Live(FirewallActivityResult),
    Availability(ActivityAvailability),
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum ActivityAvailability {
    Offline,
    UnsupportedAgent,
}

impl From<FirewallActivityResult> for ActivityResult {
    fn from(result: FirewallActivityResult) -> Self {
        Self::Live(result)
    }
}

#[derive(Clone)]
pub(crate) struct WorkerActivityIngress(());

#[cfg(not(target_os = "linux"))]
mod unsupported {
    use std::{io, path::Path};

    use axum::{Router, http::HeaderValue};
    use headquarter_contracts::{FirewallPolicyDto, FirewallStatusDto};
    use tokio::{task::JoinHandle, time::Instant};
    use uuid::Uuid;

    use crate::helpers::firewall_reads::ReadTimedOut;
    use crate::helpers::firewall_worker::{ActivityInput, ActivityResponse};

    pub(crate) async fn forward_activity(
        _: &Path,
        _: Uuid,
        _: HeaderValue,
        _: &ActivityInput,
        _: Instant,
    ) -> Option<ActivityResponse> {
        None
    }

    pub(crate) async fn forward(
        _: &Path,
        _: Uuid,
        _: bool,
        _: HeaderValue,
        _: Instant,
    ) -> Result<Option<FirewallStatusDto>, ReadTimedOut> {
        Ok(None)
    }

    pub(crate) async fn forward_policy(
        _: &Path,
        _: Uuid,
        _: bool,
        _: bool,
        _: HeaderValue,
        _: Instant,
    ) -> Result<Option<FirewallPolicyDto>, ReadTimedOut> {
        Ok(None)
    }

    pub async fn start_owner(_: &Path, _: Router) -> io::Result<JoinHandle<()>> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

#[cfg(not(target_os = "linux"))]
pub use unsupported::start_owner;
#[cfg(not(target_os = "linux"))]
pub(crate) use unsupported::{forward, forward_activity, forward_policy};

#[cfg(target_os = "linux")]
pub use linux::start_owner;
#[cfg(target_os = "linux")]
pub(crate) use linux::{forward, forward_activity, forward_policy};

#[cfg(all(test, target_os = "linux"))]
pub(crate) use linux::tests;

#[cfg(target_os = "linux")]
mod linux {
    use std::convert::Infallible;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::path::{Component, Path};
    use std::time::Duration;
    use std::{fs, io};

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HOST};
    use axum::http::{HeaderValue, Method, Request, Response, StatusCode, Version};
    use headquarter_contracts::{DetailsResponse, FirewallPolicyDto, FirewallStatusDto};
    use headquarter_protocol::FirewallRead;
    use headquarter_protocol::firewall_activity::{
        ActivityEvent, ActivityProjection, ActivityQuery, ActivityRecord, FirewallActivityResult,
        MAX_ACTIVITY_REPLY_BYTES,
    };
    use headquarter_protocol::firewall_policy::MAX_POLICY_REPLY_BYTES;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioIo, TokioTimer};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::Semaphore;
    use tokio::task::{JoinHandle, JoinSet, spawn_blocking};
    use tokio::time::{Instant, timeout, timeout_at};
    use tower::ServiceExt;
    use uuid::Uuid;

    use crate::helpers::firewall_reads::ReadTimedOut;
    use crate::helpers::firewall_worker::{
        ActivityInput, ActivityResponse, ActivityResult, WorkerActivityIngress,
    };

    const CONNECTIONS: usize = 32;
    const HTTP_BUFFER: usize = 8192; // Hyper's minimum HTTP/1 buffer.
    const MAX_AUTHORIZATION: usize = 4096;
    const MAX_STATUS_RESPONSE: usize = 1024;
    // The redacted DTO maps the protocol fields one-for-one with shorter
    // camelCase names. Reserve 128 bytes for its tagged JSON envelope.
    const MAX_POLICY_RESPONSE: usize = MAX_POLICY_REPLY_BYTES + 128;
    const MAX_ACTIVITY_REQUEST: usize = 4096;
    const MAX_ACTIVITY_RESPONSE: usize = MAX_ACTIVITY_REPLY_BYTES + 128;
    const JSON: &str = "application/json";
    const HEADER_BUDGET: Duration = Duration::from_secs(1);
    const CONNECTION_BUDGET: Duration =
        Duration::from_millis(FirewallRead::MAX_BUDGET_MS as u64 + 3000);
    const ROUTE_PREFIX: &str = "/api/v1/devices/";
    const HOST_VALUE: &str = "localhost";
    static FORWARD_SLOTS: Semaphore = Semaphore::const_new(CONNECTIONS);

    /// The peer credentials of a connected socket pair provide the effective UID
    /// without inspecting the environment or requiring a platform FFI call.
    fn own_uid() -> io::Result<u32> {
        UnixStream::pair()?.0.peer_cred().map(|creds| creds.uid())
    }

    fn protected_path(socket: &Path, uid: u32) -> io::Result<()> {
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        if !socket.is_absolute()
            || socket.as_os_str().as_bytes().len() > 107
            || !matches!(socket.components().next_back(), Some(Component::Normal(_)))
            || socket.components().any(|part| part == Component::ParentDir)
        {
            return Err(denied());
        }
        let directory = socket.parent().ok_or_else(denied)?;
        protected_directory(directory, uid, true)
    }

    fn protected_directory(directory: &Path, uid: u32, private: bool) -> io::Result<()> {
        // Validate from the root down so every child lookup is protected by the
        // directory already checked. Root and the service UID can change the path.
        let ancestors: Vec<_> = directory.ancestors().collect();
        for path in ancestors.into_iter().rev() {
            let metadata = fs::symlink_metadata(path)?;
            let owner = metadata.uid();
            let mode = metadata.mode() & 0o7777;
            if !metadata.is_dir()
                || (owner != 0 && owner != uid)
                || mode & 0o022 != 0
                || (path == directory && (owner != uid || (private && mode != 0o700)))
            {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
        }
        Ok(())
    }

    fn same_user(stream: &UnixStream, uid: u32) -> bool {
        stream.peer_cred().is_ok_and(|creds| creds.uid() == uid)
    }

    struct BoundPath {
        path: std::path::PathBuf,
        device: u64,
        inode: u64,
    }

    impl Drop for BoundPath {
        fn drop(&mut self) {
            if fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
                metadata.file_type().is_socket()
                    && metadata.dev() == self.device
                    && metadata.ino() == self.inode
            }) {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    pub async fn start_owner(socket: &Path, app: Router) -> io::Result<JoinHandle<()>> {
        let uid = own_uid()?;
        let socket = socket.to_owned();
        let (listener, path) = spawn_blocking(move || {
            protected_path(&socket, uid)?;
            // bind fails if anything already occupies the pathname.
            let listener = std::os::unix::net::UnixListener::bind(&socket)?;
            let metadata = fs::symlink_metadata(&socket)?;
            let path = BoundPath {
                path: socket,
                device: metadata.dev(),
                inode: metadata.ino(),
            };
            Ok::<_, io::Error>((listener, path))
        })
        .await
        .map_err(io::Error::other)??;
        listener.set_nonblocking(true)?;
        let listener = UnixListener::from_std(listener)?;
        Ok(tokio::spawn(async move {
            let _path = path;
            let mut active = JoinSet::new();
            loop {
                tokio::select! {
                    _ = active.join_next(), if !active.is_empty() => {}
                    stream = listener.accept() => {
                        match stream {
                            Ok((stream, _)) if active.len() < CONNECTIONS && same_user(&stream, uid) => {
                                active.spawn(serve(stream, app.clone()));
                            }
                            Ok(_) => {}
                            Err(error) => {
                                tracing::warn!(error = %error, "api.firewall-worker.accept.failed");
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    }
                }
            }
        }))
    }

    async fn serve(stream: UnixStream, app: Router) {
        let service = service_fn(move |request| dispatch(request, app.clone()));
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .keep_alive(false)
            .half_close(false)
            .max_buf_size(HTTP_BUFFER)
            .max_headers(4)
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_BUDGET);
        let _ = timeout(
            CONNECTION_BUDGET,
            builder.serve_connection(TokioIo::new(stream), service),
        )
        .await;
    }

    #[derive(Clone, Copy)]
    enum Read {
        Status,
        Policy,
        Activity,
    }

    impl Read {
        fn suffix(self) -> &'static str {
            match self {
                Self::Status => "/firewall/status",
                Self::Policy => "/firewall/policy",
                Self::Activity => "/firewall/activity",
            }
        }

        fn response_limit(self) -> usize {
            match self {
                Self::Status => MAX_STATUS_RESPONSE,
                Self::Policy => MAX_POLICY_RESPONSE,
                Self::Activity => MAX_ACTIVITY_RESPONSE,
            }
        }

        fn classify(uri: &axum::http::Uri) -> Option<Self> {
            if uri.scheme().is_some() || uri.authority().is_some() {
                return None;
            }
            let path = uri.path().strip_prefix(ROUTE_PREFIX)?;
            [Self::Status, Self::Policy, Self::Activity]
                .into_iter()
                .find(|read| {
                    matches!(
                        (read, uri.query()),
                        (_, None)
                            | (Self::Status | Self::Policy, Some("refresh=true"))
                            | (
                                Self::Policy,
                                Some(
                                    "containerBindings=true"
                                        | "refresh=true&containerBindings=true"
                                )
                            )
                    ) && path.strip_suffix(read.suffix()).is_some_and(|id| {
                        Uuid::parse_str(id).is_ok_and(|uuid| uuid.hyphenated().to_string() == id)
                    })
                })
        }
    }

    fn authorization<T: hyper::body::Body>(request: &Request<T>) -> Option<(Read, HeaderValue)> {
        let read = Read::classify(request.uri())?;
        let headers = request.headers();
        let credential = headers.get(AUTHORIZATION)?;
        if request.version() != Version::HTTP_11
            || request.method() != Method::POST
            || credential.is_empty()
            || credential.len() > MAX_AUTHORIZATION
            || headers.get(HOST)? != HOST_VALUE
        {
            return None;
        }
        let length = headers.get(CONTENT_LENGTH);
        if matches!(read, Read::Activity) {
            let text = length?.to_str().ok()?;
            let size: usize = text.parse().ok()?;
            if !(1..=MAX_ACTIVITY_REQUEST).contains(&size)
                || size.to_string() != text
                || request.body().size_hint().exact() != Some(size as u64)
                || headers.get(CONTENT_TYPE)? != JSON
                || headers.len() != 4
            {
                return None;
            }
        } else if request.body().size_hint().exact() != Some(0)
            || length.is_some_and(|length| length != "0")
            || headers.len() != 2 + usize::from(length.is_some())
            || !headers
                .keys()
                .all(|name| name == AUTHORIZATION || name == HOST || name == CONTENT_LENGTH)
        {
            return None;
        }
        let mut credential = credential.clone();
        credential.set_sensitive(true);
        Some((read, credential))
    }

    fn activity_request(input: &ActivityInput) -> Option<Vec<u8>> {
        let start = matches!(input.query, ActivityQuery::Start { .. });
        if start == input.receipt.is_some()
            || matches!(
                input.query,
                ActivityQuery::Start {
                    projection: ActivityProjection::WithDestinations,
                    ..
                }
            )
            || input.query.validate().is_err()
            || input.container.as_ref().is_some_and(|scope| !scope.valid())
        {
            return None;
        }
        let bytes = serde_json::to_vec(input).ok()?;
        (bytes.len() <= MAX_ACTIVITY_REQUEST).then_some(bytes)
    }

    fn redacted_activity(bytes: &[u8]) -> Option<DetailsResponse<ActivityResponse>> {
        let envelope = serde_json::from_slice::<DetailsResponse<ActivityResponse>>(bytes).ok()?;
        let redacted = |row: &ActivityRecord| match &row.event {
            ActivityEvent::Allowed { traffic } | ActivityEvent::Blocked { traffic, .. } => {
                traffic.destination.is_none() && traffic.domain.is_none()
            }
            ActivityEvent::Change { .. } => true,
        };
        let safe = match &envelope.data.result {
            ActivityResult::Live(FirewallActivityResult::Page(page)) => {
                page.entries.iter().all(redacted)
            }
            ActivityResult::Live(FirewallActivityResult::Changes(page)) => {
                page.upserts.iter().all(redacted)
            }
            ActivityResult::Live(FirewallActivityResult::Unchanged) => false,
            _ => true,
        };
        safe.then_some(envelope)
    }

    fn redacted_policy(bytes: &[u8]) -> Option<DetailsResponse<FirewallPolicyDto>> {
        let envelope = serde_json::from_slice::<DetailsResponse<FirewallPolicyDto>>(bytes).ok()?;
        if let FirewallPolicyDto::Available(snapshot) = &envelope.data
            && (snapshot.with_destinations
                || snapshot.rules.iter().any(|row| row.destinations.is_some())
                || snapshot
                    .image_rules
                    .iter()
                    .any(|row| row.saved_sites.is_some()))
        {
            return None;
        }
        Some(envelope)
    }

    async fn dispatch(
        request: Request<Incoming>,
        app: Router,
    ) -> Result<Response<Body>, Infallible> {
        let Some((read, credential)) = authorization(&request) else {
            return Ok(response(StatusCode::BAD_REQUEST, Body::empty()));
        };
        let mut owner = Request::post(request.uri().clone()).header(AUTHORIZATION, credential);
        let body = if matches!(read, Read::Activity) {
            let Ok(bytes) = to_bytes(Body::new(request.into_body()), MAX_ACTIVITY_REQUEST).await
            else {
                return Ok(response(StatusCode::BAD_REQUEST, Body::empty()));
            };
            let Some(bytes) = serde_json::from_slice::<ActivityInput>(&bytes)
                .ok()
                .and_then(|input| activity_request(&input))
            else {
                return Ok(response(StatusCode::BAD_REQUEST, Body::empty()));
            };
            owner = owner
                .header(CONTENT_TYPE, JSON)
                .extension(WorkerActivityIngress(()));
            Body::from(bytes)
        } else {
            Body::empty()
        };
        let request = owner.body(body).expect("validated internal request");
        let result = app
            .oneshot(request)
            .await
            .unwrap_or_else(|never| match never {});
        if result.status() != StatusCode::OK {
            return Ok(response(StatusCode::BAD_GATEWAY, Body::empty()));
        }
        let Ok(bytes) = to_bytes(result.into_body(), read.response_limit()).await else {
            return Ok(response(StatusCode::BAD_GATEWAY, Body::empty()));
        };
        let encoded = match read {
            Read::Status => return Ok(response(StatusCode::OK, Body::from(bytes))),
            Read::Policy => {
                redacted_policy(&bytes).and_then(|policy| serde_json::to_vec(&policy).ok())
            }
            Read::Activity => {
                redacted_activity(&bytes).and_then(|activity| serde_json::to_vec(&activity).ok())
            }
        };
        let Some(encoded) = encoded.filter(|encoded| encoded.len() <= read.response_limit()) else {
            return Ok(response(StatusCode::BAD_GATEWAY, Body::empty()));
        };
        let body = Body::from(encoded);
        Ok(response(StatusCode::OK, body))
    }

    fn response(status: StatusCode, body: Body) -> Response<Body> {
        Response::builder()
            .status(status)
            .header(CACHE_CONTROL, "no-store")
            .header(CONTENT_TYPE, JSON)
            .body(body)
            .expect("static response headers")
    }

    pub(crate) async fn forward(
        socket: &Path,
        id: Uuid,
        refresh: bool,
        authorization: HeaderValue,
        deadline: Instant,
    ) -> Result<Option<FirewallStatusDto>, ReadTimedOut> {
        let Some(request) = worker_request(id, Read::Status, refresh, false, authorization, None)
        else {
            return Ok(None);
        };
        forward_read(socket, deadline, Read::Status, request, |bytes| {
            serde_json::from_slice::<DetailsResponse<FirewallStatusDto>>(bytes)
                .ok()
                .map(|envelope| envelope.data)
        })
        .await
    }

    pub(crate) async fn forward_policy(
        socket: &Path,
        id: Uuid,
        refresh: bool,
        container_bindings: bool,
        authorization: HeaderValue,
        deadline: Instant,
    ) -> Result<Option<FirewallPolicyDto>, ReadTimedOut> {
        let Some(request) = worker_request(
            id,
            Read::Policy,
            refresh,
            container_bindings,
            authorization,
            None,
        ) else {
            return Ok(None);
        };
        forward_read(socket, deadline, Read::Policy, request, |bytes| {
            redacted_policy(bytes).map(|envelope| envelope.data)
        })
        .await
    }

    pub(crate) async fn forward_activity(
        socket: &Path,
        id: Uuid,
        authorization: HeaderValue,
        input: &ActivityInput,
        deadline: Instant,
    ) -> Option<ActivityResponse> {
        let body = activity_request(input)?;
        let request = worker_request(id, Read::Activity, false, false, authorization, Some(body))?;
        forward_read(socket, deadline, Read::Activity, request, |bytes| {
            redacted_activity(bytes).map(|envelope| envelope.data)
        })
        .await
        .ok()
        .flatten()
    }

    fn worker_request(
        id: Uuid,
        read: Read,
        refresh: bool,
        container_bindings: bool,
        mut authorization: HeaderValue,
        payload: Option<Vec<u8>>,
    ) -> Option<Request<Body>> {
        if authorization.is_empty() || authorization.len() > MAX_AUTHORIZATION {
            return None;
        }
        authorization.set_sensitive(true);
        let query = match (refresh, container_bindings) {
            (false, false) => "",
            (true, false) => "?refresh=true",
            (false, true) => "?containerBindings=true",
            (true, true) => "?refresh=true&containerBindings=true",
        };
        let suffix = read.suffix();
        let mut request = Request::post(format!("{ROUTE_PREFIX}{id}{suffix}{query}"))
            .header(HOST, HOST_VALUE)
            .header(AUTHORIZATION, authorization);
        let body = if let Some(payload) = payload {
            request = request
                .header(CONTENT_TYPE, JSON)
                .header(CONTENT_LENGTH, payload.len().to_string());
            Body::from(payload)
        } else {
            Body::empty()
        };
        request.body(body).ok()
    }

    async fn forward_read<T>(
        socket: &Path,
        deadline: Instant,
        read: Read,
        request: Request<Body>,
        decode: fn(&[u8]) -> Option<T>,
    ) -> Result<Option<T>, ReadTimedOut> {
        let Ok(permit) = FORWARD_SLOTS.try_acquire() else {
            return Ok(None);
        };
        let deadline = deadline.min(Instant::now() + CONNECTION_BUDGET);
        if deadline <= Instant::now() {
            return Err(ReadTimedOut);
        }
        timeout_at(deadline, async {
            let uid = own_uid().ok()?;
            let socket = socket.to_owned();
            let (_permit, socket) = spawn_blocking(move || {
                protected_path(&socket, uid).ok()?;
                let metadata = fs::symlink_metadata(&socket).ok()?;
                (metadata.file_type().is_socket() && metadata.uid() == uid)
                    .then_some((permit, socket))
            })
            .await
            .ok()??;
            let stream = UnixStream::connect(socket).await.ok()?;
            if !same_user(&stream, uid) {
                return None;
            }
            exchange(stream, request, read, decode).await
        })
        .await
        .map_err(|_| ReadTimedOut)
    }

    async fn exchange<T>(
        stream: UnixStream,
        request: Request<Body>,
        read: Read,
        decode: fn(&[u8]) -> Option<T>,
    ) -> Option<T> {
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(HTTP_BUFFER)
            .max_headers(8)
            .handshake(TokioIo::new(stream))
            .await
            .ok()?;
        // Drive the connection in this future so cancellation closes the
        // socket and drops the pending owner request.
        let (wire, result) = tokio::join!(connection, async move {
            let response = sender.send_request(request).await.ok()?;
            if response.status() != StatusCode::OK
                || response.headers().get(CACHE_CONTROL)? != "no-store"
                || response.headers().get(CONTENT_TYPE)? != JSON
            {
                return None;
            }
            let bytes = to_bytes(Body::new(response.into_body()), read.response_limit())
                .await
                .ok()?;
            decode(&bytes)
        });
        wire.ok()?;
        result
    }

    #[cfg(test)]
    pub(crate) mod tests {
        use std::os::unix::fs::DirBuilderExt;
        use std::path::PathBuf;

        use axum::{Json, routing::post};
        use ring::rand::{SecureRandom, SystemRandom};

        use super::*;

        #[must_use]
        pub(crate) struct TestSocket(PathBuf);

        impl TestSocket {
            pub(crate) fn new() -> io::Result<Self> {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                let uid = own_uid()?;
                if !home.is_absolute() || home.components().any(|part| part == Component::ParentDir)
                {
                    return Err(io::Error::from(io::ErrorKind::PermissionDenied));
                }
                protected_directory(&home, uid, false)?;
                let mut random = [0; 8];
                SystemRandom::new()
                    .fill(&mut random)
                    .map_err(|_| io::Error::other("could not generate test socket path"))?;
                let directory = home.join(format!(".hq-{:016x}", u64::from_ne_bytes(random)));
                fs::DirBuilder::new().mode(0o700).create(&directory)?;
                let socket = Self(directory.join("s"));
                protected_path(socket.path(), uid)?;
                Ok(socket)
            }

            pub(crate) fn path(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for TestSocket {
            fn drop(&mut self) {
                let _ = fs::remove_file(self.path());
                if let Some(directory) = self.path().parent() {
                    let _ = fs::remove_dir(directory);
                }
            }
        }

        const DEVICE: &str = "01234567-89ab-cdef-0123-456789abcdef";
        const PATH: &str = "/api/v1/devices/01234567-89ab-cdef-0123-456789abcdef/firewall/status";
        const POLICY_PATH: &str =
            "/api/v1/devices/01234567-89ab-cdef-0123-456789abcdef/firewall/policy";
        const CREDENTIAL: &str = "Bearer fixture";

        #[test]
        fn admits_only_empty_canonical_firewall_requests() {
            let build = |method, uri: &str, body| {
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(HOST, HOST_VALUE)
                    .header(AUTHORIZATION, CREDENTIAL)
                    .body(body)
                    .unwrap()
            };
            assert!(matches!(
                authorization(&build(Method::POST, PATH, Body::empty())),
                Some((Read::Status, _))
            ));
            assert!(matches!(
                authorization(&build(Method::POST, POLICY_PATH, Body::empty())),
                Some((Read::Policy, _))
            ));
            for query in [
                "refresh=true",
                "containerBindings=true",
                "refresh=true&containerBindings=true",
            ] {
                assert!(matches!(
                    authorization(&build(
                        Method::POST,
                        &format!("{POLICY_PATH}?{query}"),
                        Body::empty()
                    )),
                    Some((Read::Policy, _))
                ));
            }
            for uri in [
                "/api/v1/devices",
                "/api/v1/devices/01234567-89AB-CDEF-0123-456789ABCDEF/firewall/status",
                &format!("{PATH}?refresh=false"),
                &format!("{PATH}?refresh=true&extra=true"),
                &format!("http://localhost{PATH}"),
                &format!("{POLICY_PATH}?withDestinations=true"),
                &format!("{POLICY_PATH}?withDestinations=false"),
                &format!("{POLICY_PATH}?refresh=true&withDestinations=true"),
                &format!("{POLICY_PATH}?refresh=true&refresh=true"),
                &format!("{POLICY_PATH}?containerBindings=false"),
                &format!("{POLICY_PATH}?containerBindings=true&refresh=true"),
                &format!("{POLICY_PATH}?containerBindings=true&containerBindings=true"),
                &format!("{POLICY_PATH}?containerBindings=true&withDestinations=true"),
                &format!("{PATH}?containerBindings=true"),
                &format!("{ACTIVITY_PATH}?containerBindings=true"),
            ] {
                assert!(authorization(&build(Method::POST, uri, Body::empty())).is_none());
            }
            assert!(authorization(&build(Method::GET, PATH, Body::empty())).is_none());
            assert!(authorization(&build(Method::POST, PATH, Body::from("extra"))).is_none());
            let mut duplicate = build(Method::POST, PATH, Body::empty());
            duplicate
                .headers_mut()
                .append(AUTHORIZATION, HeaderValue::from_static(CREDENTIAL));
            assert!(authorization(&duplicate).is_none());
        }

        #[tokio::test]
        async fn wire_dispatches_the_owner_route_with_only_authorization() {
            let socket = TestSocket::new().unwrap();
            let app = Router::new().route(
                PATH,
                post(|request: Request<Body>| async move {
                    assert_eq!(request.uri().query(), Some("refresh=true"));
                    assert_eq!(request.headers().len(), 1);
                    assert_eq!(request.headers().get(AUTHORIZATION).unwrap(), CREDENTIAL);
                    assert!(request.headers().get(AUTHORIZATION).unwrap().is_sensitive());
                    Json(DetailsResponse {
                        data: FirewallStatusDto::Offline,
                    })
                }),
            );
            let owner = start_owner(socket.path(), app).await.unwrap();
            assert!(start_owner(socket.path(), Router::new()).await.is_err());
            let result = timeout(
                Duration::from_secs(3),
                forward(
                    socket.path(),
                    Uuid::parse_str(DEVICE).unwrap(),
                    true,
                    HeaderValue::from_static(CREDENTIAL),
                    Instant::now() + Duration::from_secs(2),
                ),
            )
            .await
            .unwrap();
            assert!(matches!(result, Ok(Some(FirewallStatusDto::Offline))));
            owner.abort();
            assert!(owner.await.unwrap_err().is_cancelled());
            assert!(!socket.path().exists());
        }

        fn policy_body() -> serde_json::Value {
            serde_json::json!({
                "data": {
                    "state": "available",
                    "policy": {
                        "revisions": {
                            "rulesRevision": "rules:1",
                            "statusRevision": "status:1",
                            "inventoryRevision": null,
                        },
                        "policyVersion": 2,
                        "savedPolicyVersion": 2,
                        "rules": [{
                            "target": {"kind": "application", "id": "example"},
                            "savedMode": "limit",
                            "effectiveMode": null,
                            "coverage": "inactive",
                            "pending": false,
                        }],
                        "workloads": [],
                        "imageRules": [{
                            "repository": "example",
                            "savedMode": "limit",
                            "pending": false,
                        }],
                    },
                },
            })
        }

        #[test]
        fn policy_decoder_rejects_malformed_and_destination_bearing_payloads() {
            let redacted = policy_body();
            assert!(redacted_policy(&serde_json::to_vec(&redacted).unwrap()).is_some());
            for (field, value) in [
                (
                    "/data/policy",
                    serde_json::json!({"withDestinations": true}),
                ),
                (
                    "/data/policy/imageRules/0",
                    serde_json::json!({"savedSites": ["private.example"]}),
                ),
                (
                    "/data/policy/rules/0",
                    serde_json::json!({"destinations": {
                        "savedSites": ["private.example"], "effectiveSites": null,
                        "savedNetworks": null, "savedSkipExit": null,
                    }}),
                ),
                (
                    "/data/policy",
                    serde_json::json!({"policyVersion": "invalid"}),
                ),
            ] {
                let mut payload = redacted.clone();
                payload
                    .pointer_mut(field)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .extend(value.as_object().unwrap().clone());
                assert!(redacted_policy(&serde_json::to_vec(&payload).unwrap()).is_none());
            }
        }

        #[tokio::test]
        async fn wire_forwards_only_bounded_redacted_policy() {
            let socket = TestSocket::new().unwrap();
            let app = Router::new().route(
                POLICY_PATH,
                post(|request: Request<Body>| async move {
                    assert_eq!(request.headers().len(), 1);
                    let mut payload = policy_body();
                    if request.headers().get(AUTHORIZATION).unwrap() == "Bearer oversized" {
                        payload["data"]["policy"]["revisions"]["rulesRevision"] =
                            serde_json::Value::String("x".repeat(MAX_POLICY_RESPONSE));
                    } else {
                        match request.uri().query() {
                            Some("refresh=true") => {
                                payload["data"]["policy"]["withDestinations"] =
                                    serde_json::Value::Bool(true);
                            }
                            Some("containerBindings=true") => {
                                payload["data"]["policy"]["revisions"]["rulesRevision"] =
                                    serde_json::json!("container");
                            }
                            Some("refresh=true&containerBindings=true") => {
                                payload["data"]["policy"]["revisions"]["rulesRevision"] =
                                    serde_json::json!("refreshed-container");
                            }
                            None => {}
                            Some(_) => unreachable!(),
                        }
                    }
                    Json(payload)
                }),
            );
            let owner = start_owner(socket.path(), app).await.unwrap();
            let id = Uuid::parse_str(DEVICE).unwrap();
            let call = |refresh, container_bindings, authorization| {
                forward_policy(
                    socket.path(),
                    id,
                    refresh,
                    container_bindings,
                    HeaderValue::from_static(authorization),
                    Instant::now() + Duration::from_secs(2),
                )
            };
            assert!(matches!(
                call(false, false, CREDENTIAL).await,
                Ok(Some(FirewallPolicyDto::Available(_)))
            ));
            for (refresh, expected) in [(false, "container"), (true, "refreshed-container")] {
                assert!(matches!(
                    call(refresh, true, CREDENTIAL).await,
                    Ok(Some(FirewallPolicyDto::Available(snapshot)))
                        if snapshot.revisions.rules_revision == expected
                ));
            }
            assert!(matches!(call(true, false, CREDENTIAL).await, Ok(None)));
            assert!(matches!(
                call(false, false, "Bearer oversized").await,
                Ok(None)
            ));
            owner.abort();
            assert!(owner.await.unwrap_err().is_cancelled());
        }

        const ACTIVITY_PATH: &str =
            "/api/v1/devices/01234567-89ab-cdef-0123-456789abcdef/firewall/activity";

        fn activity_input(projection: ActivityProjection) -> ActivityInput {
            ActivityInput {
                receipt: None,
                container: None,
                query: ActivityQuery::Start {
                    filter: Default::default(),
                    projection,
                    limit: 2,
                },
            }
        }

        #[test]
        fn activity_requires_redacted_json_with_exact_content_length() {
            let input = activity_input(ActivityProjection::Redacted);
            let payload = activity_request(&input).unwrap();
            let id = Uuid::parse_str(DEVICE).unwrap();
            let credential = HeaderValue::from_static(CREDENTIAL);
            let mut request = worker_request(
                id,
                Read::Activity,
                false,
                false,
                credential.clone(),
                Some(payload.clone()),
            )
            .unwrap();
            assert!(matches!(authorization(&request), Some((Read::Activity, _))));
            request.headers_mut().insert(
                CONTENT_LENGTH,
                HeaderValue::from_str(&format!("0{}", payload.len())).unwrap(),
            );
            assert!(authorization(&request).is_none());
            let mut request = worker_request(
                id,
                Read::Activity,
                false,
                false,
                credential.clone(),
                Some(payload.clone()),
            )
            .unwrap();
            request
                .headers_mut()
                .insert("trailer", HeaderValue::from_static("x-extra"));
            assert!(authorization(&request).is_none());
            let request =
                worker_request(id, Read::Activity, true, false, credential, Some(payload)).unwrap();
            assert!(authorization(&request).is_none());
            assert!(
                activity_request(&activity_input(ActivityProjection::WithDestinations)).is_none()
            );
            let close = ActivityInput {
                receipt: None,
                container: None,
                query: ActivityQuery::Close {},
            };
            assert!(activity_request(&close).is_none());
            assert!(
                serde_json::from_slice::<ActivityInput>(
                    br#"{"query":{"op":"close"},"unknown":true}"#
                )
                .is_err()
            );
        }

        fn activity_reply(changes: bool, value: serde_json::Value) -> serde_json::Value {
            let mut row = serde_json::json!({
                "id": "entry", "first": 1, "last": 2, "count": 2, "kind": "allowed",
                "target": {"kind": "application", "id": "fixture"},
            });
            row.as_object_mut()
                .unwrap()
                .extend(value.as_object().unwrap().clone());
            let result = if changes {
                serde_json::json!({
                    "state": "changes", "activity": {
                        "generation": "one", "upserts": [row], "deleted": [], "has_more": false,
                    },
                })
            } else {
                serde_json::json!({
                    "state": "page", "activity": {
                        "generation": "one", "entries": [row], "has_older": false,
                        "can_read_changes": true,
                    },
                })
            };
            serde_json::json!({"data": {"receipt": null, "result": result}})
        }

        #[test]
        fn activity_decoder_rejects_nested_destinations_in_pages_and_changes() {
            for changes in [false, true] {
                for (value, redacted) in [
                    (serde_json::json!({}), true),
                    (serde_json::json!({"domain": "private.example"}), false),
                    (serde_json::json!({"destination": "192.0.2.3"}), false),
                ] {
                    let bytes = serde_json::to_vec(&activity_reply(changes, value)).unwrap();
                    assert_eq!(redacted_activity(&bytes).is_some(), redacted);
                }
            }
        }

        #[tokio::test]
        async fn wire_marks_only_validated_activity_and_blocks_sensitive_replies() {
            let socket = TestSocket::new().unwrap();
            let app = Router::new().route(
                ACTIVITY_PATH,
                post(|request: Request<Body>| async move {
                    assert!(
                        request
                            .extensions()
                            .get::<WorkerActivityIngress>()
                            .is_some()
                    );
                    assert_eq!(request.headers().get(AUTHORIZATION).unwrap(), CREDENTIAL);
                    assert_eq!(request.headers().get(CONTENT_TYPE).unwrap(), JSON);
                    let body = to_bytes(request.into_body(), MAX_ACTIVITY_REQUEST)
                        .await
                        .unwrap();
                    let input: ActivityInput = serde_json::from_slice(&body).unwrap();
                    let container = input.container.unwrap();
                    assert_eq!(container.target_id, "fixture");
                    assert_eq!(container.runtime, "docker");
                    assert_eq!(container.instance, "container");
                    assert_eq!(container.owner_uid, 1000);
                    assert_eq!(container.incarnation, "instance:1");
                    let ActivityQuery::Start { filter, .. } = input.query else {
                        unreachable!();
                    };
                    let values = if filter.search.is_some() {
                        serde_json::json!({"domain": "private.example"})
                    } else {
                        serde_json::json!({})
                    };
                    Json(activity_reply(false, values))
                }),
            );
            let owner = start_owner(socket.path(), app).await.unwrap();
            let mut input = activity_input(ActivityProjection::Redacted);
            input.container = Some(
                serde_json::from_value(serde_json::json!({
                    "targetId": "fixture",
                    "runtime": "docker",
                    "instance": "container",
                    "ownerUid": 1000,
                    "incarnation": "instance:1",
                }))
                .unwrap(),
            );
            let id = Uuid::parse_str(DEVICE).unwrap();
            let credential = HeaderValue::from_static(CREDENTIAL);
            let deadline = Instant::now() + Duration::from_secs(2);
            let result = forward_activity(socket.path(), id, credential.clone(), &input, deadline)
                .await
                .unwrap();
            assert!(matches!(
                result.result,
                ActivityResult::Live(FirewallActivityResult::Page(_))
            ));
            if let ActivityQuery::Start { filter, .. } = &mut input.query {
                filter.search = Some("fixture".to_owned());
            }
            assert!(
                forward_activity(socket.path(), id, credential, &input, deadline)
                    .await
                    .is_none()
            );
            owner.abort();
            assert!(owner.await.unwrap_err().is_cancelled());
        }

        #[tokio::test]
        async fn rejects_relative_and_unprotected_socket_paths() {
            for path in [
                "relative.sock",
                "/tmp/status.sock",
                "/dev/../tmp/status.sock",
            ] {
                let error = protected_path(Path::new(path), own_uid().unwrap()).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            }
        }
    }
}
