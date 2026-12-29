//! Read-only client for Palladium's proposed local v2 socket. The caller supplies an
//! administrator-configured socket path and a deadline. Replies are owned by the caller;
//! this client does not collect, spool or log them.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use socket2::{Domain, SockAddr, Socket, Type};
use thiserror::Error;

/// The proposal counts the terminating newline against this limit.
const FRAME_BYTES: usize = 1024 * 1024;
const MAX_WAIT: Duration = Duration::from_secs(3);

/// The complete set of read operations this client can send.
#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ReadQuery<'a> {
    Capabilities,
    Status,
    Workloads,
    Rules,
    Activity {
        #[serde(skip_serializing_if = "Option::is_none")]
        filter: Option<ActivityFilter>,
        #[serde(skip_serializing_if = "Option::is_none")]
        before: Option<&'a str>,
        limit: u16,
    },
    ActivityChanges {
        cursor: &'a str,
        limit: u16,
    },
}

#[derive(Serialize)]
pub struct ActivityFilter {
    pub kind: ActivityKind,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    Allowed,
    Blocked,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ReadError {
    #[error("the local firewall service is stopped or missing")]
    ServiceStopped,
    #[error("the local firewall service denied this read")]
    PermissionDenied,
    #[error("the local firewall reply did not use the proposed v2 contract")]
    Incompatible,
    #[error("the local firewall request timed out")]
    TimedOut,
    #[error("the local firewall frame exceeds one MiB")]
    Oversized,
    #[error("the local firewall request is invalid")]
    InvalidRequest,
    #[error("reload firewall activity from the start")]
    CursorReset,
    #[error("the local firewall service rejected this read")]
    Rejected,
    #[error("the local firewall transport failed")]
    Transport,
}

#[derive(Serialize)]
struct Request<'a> {
    version: u8,
    #[serde(flatten)]
    query: &'a ReadQuery<'a>,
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

/// Reads one versioned result. The result retains every field the daemon permitted, including
/// the distinction between an omitted field and an empty collection. No unversioned fallback
/// is made and no daemon-provided message is kept in an error.
pub fn read(
    socket_path: &Path,
    query: ReadQuery<'_>,
    deadline: Instant,
) -> Result<Value, ReadError> {
    match &query {
        ReadQuery::Activity { limit: 0, .. } | ReadQuery::ActivityChanges { limit: 0, .. } => {
            return Err(ReadError::InvalidRequest);
        }
        _ => {}
    }
    let cursor = match &query {
        ReadQuery::Activity { before, .. } => *before,
        ReadQuery::ActivityChanges { cursor, .. } => Some(*cursor),
        _ => None,
    };
    if cursor == Some("") {
        return Err(ReadError::InvalidRequest);
    }
    if cursor.is_some_and(|value| value.len() >= FRAME_BYTES) {
        return Err(ReadError::Oversized);
    }
    let deadline = deadline.min(Instant::now() + MAX_WAIT);
    let mut request = serde_json::to_vec(&Request {
        version: 2,
        query: &query,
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
        (true, Some(result), None) if valid_result(&query, &result) => Ok(result),
        (false, None, Some(error)) => Err(match error.code.as_str() {
            "permission_denied" => ReadError::PermissionDenied,
            "cursor_reset" => ReadError::CursorReset,
            "unsupported_version" => ReadError::Incompatible,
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
        ReadQuery::Activity { .. } => {
            array("entries")
                && text("generation")
                && text("changes_cursor")
                && value.get("older_cursor").is_some_and(|cursor| {
                    cursor.is_null() || cursor.as_str().is_some_and(|text| !text.is_empty())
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

    use uuid::Uuid;

    fn with_socket(
        request: Value,
        response: Vec<u8>,
        query: ReadQuery<'_>,
    ) -> Result<Value, ReadError> {
        let path = std::env::temp_dir().join(format!("hq-firewall-{}.sock", Uuid::now_v7()));
        let listener = UnixListener::bind(&path).expect("fixture socket");
        listener.set_nonblocking(true).expect("bounded accept");
        let fixture = thread::spawn(move || {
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
        });
        let result = read(&path, query, Instant::now() + MAX_WAIT);
        fixture.join().expect("fixture reply");
        fs::remove_file(path).expect("remove fixture socket");
        result
    }

    fn query(wire: &Value) -> ReadQuery<'_> {
        let page_limit =
            || u16::try_from(wire["limit"].as_u64().expect("page limit")).expect("u16");
        match wire["op"].as_str().expect("operation") {
            "capabilities" => ReadQuery::Capabilities,
            "status" => ReadQuery::Status,
            "workloads" => ReadQuery::Workloads,
            "rules" => ReadQuery::Rules,
            "activity" => ReadQuery::Activity {
                filter: wire["filter"]["kind"].as_str().map(|kind| ActivityFilter {
                    kind: match kind {
                        "allowed" => ActivityKind::Allowed,
                        "blocked" => ActivityKind::Blocked,
                        unexpected => panic!("unexpected filter kind {unexpected}"),
                    },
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
    fn reads_the_palladium_proposal_without_sending_fixture_actor_identity() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../fixtures/palladium/local-api-v2-read.json"
        ))
        .expect("Palladium fixtures");
        for example in fixtures["examples"].as_array().expect("examples") {
            let request = &example["request"];
            let response = &example["response"];
            let wire = format!("{response}\n").into_bytes();
            let result = with_socket(request.clone(), wire, query(request));
            let expected = match response["error"]["code"].as_str() {
                Some("permission_denied") => Err(ReadError::PermissionDenied),
                Some("cursor_reset") => Err(ReadError::CursorReset),
                None => Ok(response["result"].clone()),
                unexpected => panic!("unexpected error {unexpected:?}"),
            };
            assert_eq!(result, expected, "{}", example["name"]);
        }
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
