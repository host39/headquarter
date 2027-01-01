//! Client for Palladium's local v2 socket. The caller supplies an
//! administrator-configured socket path and a deadline. Replies are owned by the caller;
//! this client does not collect, spool or log them.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use socket2::{Domain, SockAddr, Socket, Type};
use thiserror::Error;

pub mod activity;
pub(crate) mod live_activity;
pub mod management;
pub mod policy;
pub(crate) mod status;
pub use headquarter_protocol::firewall_activity::ActivityKind;
pub use policy::{PolicySnapshot, PolicySnapshotError, read_policy_snapshot};

/// The proposal counts the terminating newline against this limit.
const FRAME_BYTES: usize = 1024 * 1024;
const MAX_WAIT: Duration = Duration::from_secs(3);
const MAX_PAGE: u16 = 256;
const MAX_ACTIVITY_SEARCH_BYTES: usize = 256;
const MAX_SESSION_TOKEN_BYTES: usize = 256;
const SESSION_LIFETIME: Duration = Duration::from_secs(60 * 60);

/// The complete set of read operations this client can send.
#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ReadQuery<'a> {
    Capabilities,
    Status,
    Workloads,
    Rules,
    #[serde(rename = "export")]
    PolicyExport,
    Activity {
        #[serde(skip_serializing_if = "Option::is_none")]
        filter: Option<ActivityFilter<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        before: Option<&'a str>,
        limit: u16,
    },
    ActivityChanges {
        cursor: &'a str,
        limit: u16,
    },
}

/// Keep the same filter when requesting older pages from one Activity view.
#[derive(Clone, Copy, Serialize)]
pub struct ActivityFilter<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<ActivityKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search: Option<&'a str>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ReadError {
    #[error("the local firewall service is stopped or missing")]
    ServiceStopped,
    #[error("the local firewall service denied this read")]
    PermissionDenied,
    #[error("the local firewall reply did not use the v2 contract")]
    Incompatible,
    #[error("the local firewall request timed out")]
    TimedOut,
    #[error("the local firewall frame exceeds one MiB")]
    Oversized,
    #[error("the local firewall request is invalid")]
    InvalidRequest,
    #[error("the local firewall rules revision changed")]
    StaleRevision,
    #[error("the local firewall workload changed")]
    StaleTarget,
    #[error("reload firewall activity from the start")]
    CursorReset,
    #[error("the local firewall service does not support this read")]
    Unsupported,
    #[error("the local firewall service rejected this read")]
    Rejected,
    #[error("the local firewall transport failed")]
    Transport,
}

/// An Activity read session for one configured socket. Close it explicitly when finished.
/// The daemon also expires abandoned sessions. The token stays private to this handle.
pub struct ActivitySession {
    socket_path: PathBuf,
    token: String,
    expires: Instant,
}

impl ActivitySession {
    pub fn open(socket_path: &Path, deadline: Instant) -> Result<Self, ReadError> {
        let expires = Instant::now() + SESSION_LIFETIME;
        let result = exchange(
            socket_path,
            SessionOperation::Open,
            None,
            deadline,
            |result| session_token(result).is_some(),
        )?;
        let token = session_token(&result).ok_or(ReadError::Incompatible)?;
        Ok(Self {
            socket_path: socket_path.to_owned(),
            token: token.to_owned(),
            expires,
        })
    }

    pub fn read(&self, query: ReadQuery<'_>, deadline: Instant) -> Result<Value, ReadError> {
        if !matches!(
            &query,
            ReadQuery::Activity { .. } | ReadQuery::ActivityChanges { .. }
        ) {
            return Err(ReadError::InvalidRequest);
        }
        self.check_lifetime()?;
        read_query(
            &self.socket_path,
            query,
            Some(&self.token),
            deadline.min(self.expires),
        )
    }

    pub fn close(self, deadline: Instant) -> Result<(), ReadError> {
        self.check_lifetime()?;
        close_session(&self.socket_path, &self.token, deadline.min(self.expires))
    }

    fn check_lifetime(&self) -> Result<(), ReadError> {
        if Instant::now() < self.expires {
            Ok(())
        } else {
            Err(ReadError::PermissionDenied)
        }
    }
}

fn close_session(socket_path: &Path, token: &str, deadline: Instant) -> Result<(), ReadError> {
    exchange(
        socket_path,
        SessionOperation::Close,
        Some(token),
        deadline,
        |result| {
            result
                .as_object()
                .is_some_and(|fields| fields.len() == 1 && result["closed"] == true)
        },
    )
    .map(|_| ())
}

fn open_scoped_session(
    socket_path: &Path,
    grants: &[&str],
    deadline: Instant,
) -> Result<String, ReadError> {
    let result = exchange(
        socket_path,
        SessionOperation::OpenScoped { grants },
        None,
        deadline,
        |result| session_token(result).is_some(),
    )?;
    session_token(&result)
        .map(str::to_owned)
        .ok_or(ReadError::Incompatible)
}

fn session_token(result: &Value) -> Option<&str> {
    result.get("session")?.as_str().filter(|token| {
        !token.is_empty()
            && token.len() <= MAX_SESSION_TOKEN_BYTES
            && !token
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
    })
}

#[derive(Serialize)]
#[serde(tag = "op")]
enum SessionOperation<'a> {
    #[serde(rename = "open_session")]
    Open,
    #[serde(rename = "open_scoped_session")]
    OpenScoped { grants: &'a [&'a str] },
    #[serde(rename = "close_session")]
    Close,
}

#[derive(Serialize)]
struct Request<'a, Operation> {
    version: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<&'a str>,
    #[serde(flatten)]
    operation: Operation,
}

#[derive(Deserialize)]
struct Reply {
    ok: bool,
    result: Option<Value>,
    error: Option<Denial>,
}

#[derive(Deserialize)]
struct Denial {
    code: String,
}

/// Reads one versioned result without opening a session. Use [`ActivitySession`] for Activity
/// reads on daemons that require one. The result retains every field the daemon permitted, including
/// the distinction between an omitted field and an empty collection. No unversioned fallback
/// is made and no daemon-provided message is kept in an error.
pub fn read(
    socket_path: &Path,
    query: ReadQuery<'_>,
    deadline: Instant,
) -> Result<Value, ReadError> {
    read_query(socket_path, query, None, deadline)
}

fn read_query(
    socket_path: &Path,
    query: ReadQuery<'_>,
    session: Option<&str>,
    deadline: Instant,
) -> Result<Value, ReadError> {
    if matches!(query, ReadQuery::PolicyExport) && session.is_none() {
        return Err(ReadError::PermissionDenied);
    }
    let cursor = match &query {
        ReadQuery::Activity { limit, .. } | ReadQuery::ActivityChanges { limit, .. }
            if !(1..=MAX_PAGE).contains(limit) =>
        {
            return Err(ReadError::InvalidRequest);
        }
        ReadQuery::Activity { before, filter, .. } => {
            validate_activity_filter(*filter)?;
            *before
        }
        ReadQuery::ActivityChanges { cursor, .. } => Some(*cursor),
        _ => None,
    };
    if cursor == Some("") {
        return Err(ReadError::InvalidRequest);
    }
    if cursor.is_some_and(|value| value.len() >= FRAME_BYTES) {
        return Err(ReadError::Oversized);
    }
    exchange(socket_path, &query, session, deadline, |result| {
        valid_result(&query, result)
    })
    .map_err(|error| match error {
        ReadError::InvalidRequest => ReadError::Rejected,
        error => error,
    })
}

fn validate_activity_filter(filter: Option<ActivityFilter<'_>>) -> Result<(), ReadError> {
    if filter
        .and_then(|filter| filter.search)
        .is_some_and(|search| search.len() > MAX_ACTIVITY_SEARCH_BYTES)
    {
        return Err(ReadError::InvalidRequest);
    }
    Ok(())
}

fn exchange(
    socket_path: &Path,
    operation: impl Serialize,
    session: Option<&str>,
    deadline: Instant,
    validate: impl FnOnce(&Value) -> bool,
) -> Result<Value, ReadError> {
    let deadline = deadline.min(Instant::now() + MAX_WAIT);
    let mut request = serde_json::to_vec(&Request {
        version: 2,
        session,
        operation,
    })
    .map_err(|_| ReadError::InvalidRequest)?;
    if request.len() >= FRAME_BYTES {
        return Err(ReadError::Oversized);
    }
    request.push(b'\n');

    if !socket_path.is_absolute() || socket_path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(ReadError::InvalidRequest);
    }
    let address = SockAddr::unix(socket_path).map_err(|_| ReadError::InvalidRequest)?;
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None).map_err(map_io)?;
    socket
        .connect_timeout(&address, remaining(deadline)?)
        .map_err(map_io)?;
    let mut stream: UnixStream = socket.into();
    send(&mut stream, &request, deadline)?;
    let response = receive(&mut stream, deadline)?;
    remaining(deadline)?;
    let reply: Reply = serde_json::from_slice(&response).map_err(|_| ReadError::Incompatible)?;
    let result = match (reply.ok, reply.result, reply.error) {
        (true, Some(result), None) if validate(&result) => Ok(result),
        (false, None, Some(error)) => Err(match error.code.as_str() {
            "invalid_request" => ReadError::InvalidRequest,
            "permission_denied" => ReadError::PermissionDenied,
            "stale_revision" => ReadError::StaleRevision,
            "stale_target" => ReadError::StaleTarget,
            "cursor_reset" => ReadError::CursorReset,
            "unsupported_version" => ReadError::Incompatible,
            "unsupported" => ReadError::Unsupported,
            _ => ReadError::Rejected,
        }),
        _ => Err(ReadError::Incompatible),
    };
    remaining(deadline)?;
    result
}

fn valid_result(query: &ReadQuery<'_>, value: &Value) -> bool {
    let text = |name| value[name].as_str().is_some_and(|text| !text.is_empty());
    let array = |name| value[name].is_array();
    match query {
        ReadQuery::Capabilities => {
            let cache = &value["cache"];
            value["version"] == 2
                && text("device")
                && text("grant_generation")
                && value["permissions"]
                    .as_array()
                    .is_some_and(|items| items.iter().all(Value::is_string))
                && value.get("operations").is_none_or(|operations| {
                    operations.as_array().is_some_and(|items| {
                        items
                            .iter()
                            .all(|item| item.as_str().is_some_and(|op| !op.is_empty()))
                    })
                })
                && value["revisions"].is_object()
                && cache["enabled"].is_boolean()
                && cache["generation"]
                    .as_str()
                    .is_some_and(|text| !text.is_empty())
                && [
                    "status_ttl_seconds",
                    "rules_ttl_seconds",
                    "activity_ttl_seconds",
                    "max_memory_mb",
                ]
                .into_iter()
                .all(|name| cache[name].as_u64().is_some())
        }
        ReadQuery::Status => {
            value["on"].is_boolean() && value["enforcing"].is_boolean() && text("status_revision")
        }
        ReadQuery::Workloads => array("workloads") && text("rules_revision"),
        ReadQuery::Rules => array("rules") && text("rules_revision"),
        ReadQuery::PolicyExport => {
            value["version"] == 2
                && value["policy"]["apps"].is_array()
                && value["containers"].is_array()
        }
        ReadQuery::Activity { .. } => {
            text("generation")
                && array("entries")
                && ["older_cursor", "changes_cursor"].into_iter().all(|name| {
                    value
                        .get(name)
                        .is_some_and(|cursor| cursor.is_null() || text(name))
                })
        }
        ReadQuery::ActivityChanges { .. } => {
            array("upserts")
                && array("deleted")
                && text("generation")
                && text("changes_cursor")
                && value["has_more"].is_boolean()
        }
    }
}

fn send(stream: &mut UnixStream, mut request: &[u8], deadline: Instant) -> Result<(), ReadError> {
    while !request.is_empty() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(map_io)?;
        let written = stream.write(request).map_err(map_io)?;
        if written == 0 {
            return Err(ReadError::Transport);
        }
        request = &request[written..];
    }
    Ok(())
}

fn receive(stream: &mut UnixStream, deadline: Instant) -> Result<Vec<u8>, ReadError> {
    let mut response = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(map_io)?;
        let available = (FRAME_BYTES - response.len()).min(chunk.len());
        let count = stream.read(&mut chunk[..available]).map_err(map_io)?;
        if count == 0 {
            return Err(ReadError::Incompatible);
        }
        let bytes = &chunk[..count];
        if let Some(newline) = bytes.iter().position(|byte| *byte == b'\n') {
            response.extend_from_slice(&bytes[..newline]);
            return Ok(response);
        }
        response.extend_from_slice(bytes);
        if response.len() == FRAME_BYTES {
            return Err(ReadError::Oversized);
        }
    }
}

fn remaining(deadline: Instant) -> Result<Duration, ReadError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(ReadError::TimedOut)
}

fn map_io(error: io::Error) -> ReadError {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => ReadError::ServiceStopped,
        io::ErrorKind::PermissionDenied => ReadError::PermissionDenied,
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ReadError::TimedOut,
        _ => ReadError::Transport,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;
    use std::thread;

    use serde_json::json;
    use uuid::Uuid;

    pub(super) fn with_exchanges<T>(
        exchanges: Vec<(Value, Vec<u8>)>,
        run: impl FnOnce(&Path) -> T,
    ) -> T {
        let path = std::env::temp_dir().join(format!("hq-firewall-{}.sock", Uuid::now_v7()));
        let listener = UnixListener::bind(&path).expect("fixture socket");
        listener.set_nonblocking(true).expect("bounded accept");
        let fixture = thread::spawn(move || {
            for (request, response) in exchanges {
                let deadline = Instant::now() + MAX_WAIT;
                let mut client = loop {
                    match listener.accept() {
                        Ok((client, _)) => break client,
                        Err(error)
                            if error.kind() == io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("fixture did not receive a connection: {error}"),
                    }
                };
                client
                    .set_read_timeout(Some(MAX_WAIT))
                    .expect("bounded read");
                let mut line = String::new();
                BufReader::new(&client)
                    .read_line(&mut line)
                    .expect("request line");
                assert!(line.ends_with('\n'));
                assert_eq!(
                    serde_json::from_str::<Value>(&line).expect("request"),
                    request
                );
                // Oversized fixtures can be cut off by the client before this write finishes.
                if let Err(error) = client.write_all(&response) {
                    assert!(matches!(
                        error.kind(),
                        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                    ));
                }
            }
        });
        let result = run(&path);
        fixture.join().expect("fixture reply");
        fs::remove_file(path).expect("remove fixture socket");
        result
    }

    fn with_socket(
        request: Value,
        response: Vec<u8>,
        query: ReadQuery<'_>,
    ) -> Result<Value, ReadError> {
        with_exchanges(vec![(request, response)], |path| {
            read(path, query, Instant::now() + MAX_WAIT)
        })
    }

    pub(super) fn wire(request: Value, response: Value) -> (Value, Vec<u8>) {
        (request, format!("{response}\n").into_bytes())
    }

    fn query(wire: &Value) -> ReadQuery<'_> {
        let page_limit = || u16::try_from(wire["limit"].as_u64().unwrap_or(100)).expect("u16");
        match wire["op"].as_str().expect("operation") {
            "capabilities" => ReadQuery::Capabilities,
            "status" => ReadQuery::Status,
            "workloads" => ReadQuery::Workloads,
            "rules" => ReadQuery::Rules,
            "export" => ReadQuery::PolicyExport,
            "activity" => ReadQuery::Activity {
                filter: wire.get("filter").map(|filter| ActivityFilter {
                    kind: filter["kind"].as_str().map(|kind| match kind {
                        "allowed" => ActivityKind::Allowed,
                        "blocked" => ActivityKind::Blocked,
                        "change" => ActivityKind::Change,
                        unexpected => panic!("unexpected filter kind {unexpected}"),
                    }),
                    search: filter["search"].as_str(),
                }),
                before: wire["before"].as_str(),
                limit: page_limit(),
            },
            "activity_changes" => ReadQuery::ActivityChanges {
                cursor: wire["cursor"].as_str().expect("changes cursor"),
                limit: page_limit(),
            },
            unexpected => panic!("unexpected operation {unexpected}"),
        }
    }

    #[test]
    fn reads_published_palladium_examples_in_their_authorized_sessions() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../fixtures/palladium/local-api-v2-read.json"
        ))
        .expect("Palladium fixtures");
        let examples = fixtures["examples"].as_array().expect("examples");
        let expected = |response: &Value| match response["error"]["code"].as_str() {
            Some("permission_denied") => Err(ReadError::PermissionDenied),
            Some("cursor_reset") => Err(ReadError::CursorReset),
            None => Ok(response["result"].clone()),
            unexpected => panic!("unexpected error {unexpected:?}"),
        };
        for example in examples
            .iter()
            .filter(|example| example["request"].get("session").is_none())
        {
            let request = &example["request"];
            let response = &example["response"];
            let result = with_socket(
                request.clone(),
                format!("{response}\n").into_bytes(),
                query(request),
            );
            assert_eq!(result, expected(response), "{}", example["name"]);
        }

        for names in [
            &[
                "historical_activity",
                "older_page",
                "folded_activity_and_expiry",
                "unchanged_activity",
                "reset_after_clear",
            ][..],
            &["deny_viewer_activity"][..],
        ] {
            let reads: Vec<_> = names
                .iter()
                .map(|name| {
                    examples
                        .iter()
                        .find(|example| example["name"] == *name)
                        .expect("published example")
                })
                .collect();
            let token = reads[0]["request"]["session"]
                .as_str()
                .expect("fixture session");
            let mut exchanges = vec![wire(
                json!({"version": 2, "op": "open_session"}),
                json!({"ok": true, "result": {"session": token}}),
            )];
            for example in &reads {
                let mut request = example["request"].clone();
                // The adapter sends an explicit limit even when the example uses the default.
                if request.get("limit").is_none() {
                    request["limit"] = json!(100);
                }
                exchanges.push(wire(request, example["response"].clone()));
            }
            exchanges.push(wire(
                json!({"version": 2, "op": "close_session", "session": token}),
                json!({"ok": true, "result": {"closed": true}}),
            ));
            with_exchanges(exchanges, |path| {
                let deadline = || Instant::now() + MAX_WAIT;
                let session =
                    ActivitySession::open(path, deadline()).expect("open fixture session");
                for example in reads {
                    assert_eq!(
                        session.read(query(&example["request"]), deadline()),
                        expected(&example["response"]),
                        "{}",
                        example["name"]
                    );
                }
                session.close(deadline()).expect("close fixture session");
            });
        }
    }

    #[test]
    fn reads_current_activity_pages_in_one_session_and_closes_it() {
        let boundary_search = "é".repeat(MAX_ACTIVITY_SEARCH_BYTES / 2);
        let oversized_search = format!("{boundary_search}a");
        let search_only = json!({
            "generation": "fixture:activity:1", "entries": [],
            "older_cursor": null, "changes_cursor": null
        });
        let capabilities = json!({
            "version": 2, "device": "fixture-device", "grant_generation": "fixture:grants:1",
            "permissions": ["activity.read"], "workload_kinds": ["application"],
            "policy_versions": [1], "revisions": {},
            "operations": ["capabilities", "open_session", "close_session", "activity"],
            "cache": {
                "enabled": false, "status_ttl_seconds": 0, "rules_ttl_seconds": 0,
                "activity_ttl_seconds": 0, "max_memory_mb": 0, "generation": "fixture"
            }
        });
        let page = json!({
            "generation": "fixture:activity:1",
            "entries": [{
                "id": "2", "kind": "allowed", "target": {"kind": "application", "id": "fixture"},
                "first": 1, "last": 2, "count": 1
            }],
            "older_cursor": "older-fixture:1",
            "changes_cursor": "initial-changes:1"
        });
        let older = json!({
            "generation": "fixture:activity:1",
            "entries": [{
                "id": "1", "kind": "allowed", "target": {"kind": "application", "id": "fixture"},
                "first": 1, "last": 1, "count": 1
            }],
            "older_cursor": null,
            "changes_cursor": null
        });
        with_exchanges(
            vec![
                wire(
                    json!({"version": 2, "op": "capabilities"}),
                    json!({"ok": true, "result": capabilities}),
                ),
                wire(
                    json!({"version": 2, "op": "open_session"}),
                    json!({"ok": true, "result": {"session": "opaque-fixture-session"}}),
                ),
                wire(
                    json!({"version": 2, "session": "opaque-fixture-session", "op": "activity", "limit": 1,
                        "filter": {"search": boundary_search}}),
                    json!({"ok": true, "result": search_only}),
                ),
                wire(
                    json!({"version": 2, "session": "opaque-fixture-session", "op": "activity", "limit": 1,
                        "filter": {"kind": "allowed", "search": "fixture"}}),
                    json!({"ok": true, "result": page}),
                ),
                wire(
                    json!({"version": 2, "session": "opaque-fixture-session", "op": "activity",
                        "before": "older-fixture:1", "limit": 1,
                        "filter": {"kind": "allowed", "search": "fixture"}}),
                    json!({"ok": true, "result": older}),
                ),
                wire(
                    json!({"version": 2, "session": "opaque-fixture-session", "op": "close_session"}),
                    json!({"ok": true, "result": {"closed": true}}),
                ),
            ],
            |path| {
                let deadline = || Instant::now() + MAX_WAIT;
                assert_eq!(
                    read(path, ReadQuery::Capabilities, deadline()),
                    Ok(capabilities)
                );
                let session = ActivitySession::open(path, deadline()).expect("open fixture");
                assert_eq!(
                    session.read(ReadQuery::Status, deadline()),
                    Err(ReadError::InvalidRequest)
                );
                let activity = |before, limit, filter| ReadQuery::Activity {
                    filter,
                    before,
                    limit,
                };
                assert_eq!(
                    session.read(activity(None, MAX_PAGE + 1, None), deadline()),
                    Err(ReadError::InvalidRequest)
                );
                let search = |text| {
                    Some(ActivityFilter {
                        kind: None,
                        search: Some(text),
                    })
                };
                assert_eq!(
                    session.read(activity(None, 1, search(&oversized_search)), deadline()),
                    Err(ReadError::InvalidRequest)
                );
                assert_eq!(
                    session.read(activity(None, 1, search(&boundary_search)), deadline()),
                    Ok(search_only)
                );
                let combined = Some(ActivityFilter {
                    kind: Some(ActivityKind::Allowed),
                    search: Some("fixture"),
                });
                assert_eq!(
                    session.read(activity(None, 1, combined), deadline()),
                    Ok(page)
                );
                assert_eq!(
                    session.read(activity(Some("older-fixture:1"), 1, combined), deadline()),
                    Ok(older)
                );
                session.close(deadline()).expect("close fixture");
            },
        );
    }

    #[test]
    fn keeps_cursor_reset_revocation_and_unsupported_incremental_reads_distinct() {
        let denial = |code| json!({"ok":false, "error":{"code":code, "message":"fixture only"}});
        with_exchanges(
            vec![
                wire(
                    json!({"version": 2, "op": "open_session"}),
                    json!({"ok":true, "result":{"session":"opaque-fixture-session"}}),
                ),
                wire(
                    json!({"version": 2, "session": "opaque-fixture-session", "op": "activity",
                    "limit": 1, "before":"expired-fixture:1"}),
                    denial("cursor_reset"),
                ),
                wire(
                    json!({"version": 2, "session": "opaque-fixture-session", "op": "activity_changes",
                    "limit": 1, "cursor":"changes-fixture"}),
                    denial("unsupported"),
                ),
                wire(
                    json!({"version": 2, "session": "opaque-fixture-session", "op": "activity",
                    "limit": 1}),
                    denial("permission_denied"),
                ),
                wire(
                    json!({"version": 2, "session": "opaque-fixture-session", "op": "close_session"}),
                    denial("permission_denied"),
                ),
            ],
            |path| {
                let deadline = || Instant::now() + MAX_WAIT;
                let session = ActivitySession::open(path, deadline()).expect("open fixture");
                let page = |before| ReadQuery::Activity {
                    filter: None,
                    before,
                    limit: 1,
                };
                assert_eq!(
                    session.read(page(Some("expired-fixture:1")), deadline()),
                    Err(ReadError::CursorReset)
                );
                assert_eq!(
                    session.read(
                        ReadQuery::ActivityChanges {
                            cursor: "changes-fixture",
                            limit: 1
                        },
                        deadline()
                    ),
                    Err(ReadError::Unsupported)
                );
                assert_eq!(
                    session.read(page(None), deadline()),
                    Err(ReadError::PermissionDenied)
                );
                assert_eq!(session.close(deadline()), Err(ReadError::PermissionDenied));
            },
        );
    }

    #[test]
    fn requires_explicit_cursor_fields_and_rejects_expired_sessions() {
        let query = ReadQuery::Activity {
            filter: None,
            before: None,
            limit: 1,
        };
        assert!(valid_result(
            &query,
            &json!({"entries": [], "generation": "fixture", "older_cursor": null, "changes_cursor": null})
        ));
        assert!(!valid_result(
            &query,
            &json!({"entries": [], "generation": "fixture", "older_cursor": null})
        ));
        assert!(!valid_result(
            &query,
            &json!({"entries": [], "generation": "fixture", "older_cursor": null, "changes_cursor": ""})
        ));
        assert!(!valid_result(
            &query,
            &json!({"entries": [], "generation": "fixture", "older_cursor": null, "changes_cursor": false})
        ));
        assert!(!valid_result(
            &ReadQuery::ActivityChanges {
                cursor: "fixture",
                limit: 1
            },
            &json!({"upserts": [], "deleted": [], "generation": "fixture", "changes_cursor": null, "has_more": false})
        ));
        let expired = ActivitySession {
            socket_path: PathBuf::from("/nonexistent-palladium-fixture.sock"),
            token: "expired-fixture".to_owned(),
            expires: Instant::now(),
        };
        assert_eq!(
            expired.read(query, Instant::now() + MAX_WAIT),
            Err(ReadError::PermissionDenied)
        );
        assert_eq!(
            expired.close(Instant::now() + MAX_WAIT),
            Err(ReadError::PermissionDenied)
        );
    }

    #[test]
    fn refuses_policy_export_without_a_scoped_session() {
        assert_eq!(
            read(
                Path::new("without-a-socket"),
                ReadQuery::PolicyExport,
                Instant::now() + MAX_WAIT,
            ),
            Err(ReadError::PermissionDenied)
        );
    }

    #[test]
    fn rejects_legacy_incomplete_unterminated_and_oversized_replies() {
        let status = serde_json::json!({"version": 2, "op": "status"});
        for (frame, expected) in [
            (
                b"{\"error\":\"old daemon\"}\n".to_vec(),
                ReadError::Incompatible,
            ),
            (
                b"{\"ok\":true,\"result\":{}}".to_vec(),
                ReadError::Incompatible,
            ),
            (
                b"{\"ok\":true,\"result\":{}}\n".to_vec(),
                ReadError::Incompatible,
            ),
            (vec![b' '; FRAME_BYTES], ReadError::Oversized),
        ] {
            assert_eq!(
                with_socket(status.clone(), frame, ReadQuery::Status),
                Err(expected)
            );
        }
    }

    #[test]
    fn times_out_incomplete_frames() {
        let (mut client, mut daemon) = UnixStream::pair().expect("socket pair");
        daemon.write_all(b"{\"ok\":").expect("partial reply");
        let deadline = Instant::now() + Duration::from_millis(50);
        assert_eq!(receive(&mut client, deadline), Err(ReadError::TimedOut));
    }

    #[test]
    fn rejects_expired_requests_and_distinguishes_a_missing_daemon() {
        let path = std::env::temp_dir().join(format!("hq-firewall-{}.sock", Uuid::now_v7()));
        assert_eq!(
            read(&path, ReadQuery::Status, Instant::now()),
            Err(ReadError::TimedOut)
        );
        assert_eq!(
            read(&path, ReadQuery::Status, Instant::now() + MAX_WAIT),
            Err(ReadError::ServiceStopped)
        );
    }
}
